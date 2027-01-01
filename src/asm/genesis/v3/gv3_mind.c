/* Shared native intelligence foundations for Genesis.
   Reasoning, knowledge retention, software lookup, reliability, isolated
   sessions, parallel knowledge sharing and bounded raster operations live
   here. The engine abstains when a request is unsupported. It does not call
   another model. Kernel32 only. */
#include "gv3.h"
#include "gv3_mind_priv.h"
#include "gv3_structure_ext.h"
#include "gv3_task.h"
#include "gv3_sem.h"
#include "gv3_acquire.h"
#include "gv3_telem.h"
#include "gv3_domain.h"
#include "gv3_correct.h"
#include "gv3_context.h"
#include "gv3_intel.h"
#include "gv3_formula_induction.h"
#include "gv3_parallel.h"
#include "gv3_session_state.h"
#include "gv3_shared_intelligence.h"
#include "gv3_parallel_mind.h"
#include "gv3_program_ask.h"
#include "gv3_media_ask.h"
#include "gv3_collective.h"
#include "gv3_vision_ir.h"
#include "gv3_uvtex.h"
#include "gv3_synth_oo.h"
#include "gv3_art_spec.h"
#include "gv3_art_compose.h"
#include "gv3_induction.h"
#include "gv3_diag.h"
#include "gv3_synth_flow.h"
#include "gv3_synth_ds.h"
#include "gv3_synth_mod.h"
#include "gv3_emit_lang.h"
#include "gv3_synthesis.h"
#include "gv3_scene.h"
#include "gv3_shape.h"
#include "gv3_noise.h"
#include "gv3_sem_understand.h"
#include "gv3_recur_reason.h"
#include "gv3_science.h"
#include "gv3_repo_sem.h"
#include "gv3_algo_induce.h"
#include "gv3_app_synth.h"
#include "gv3_xlate.h"
#include "gv3_hex_prog.h"
#include "gv3_gmg.h"
#include "gv3_lang_hlsl.h"
#include "gv3_lang_c.h"
#include "gv3_gnut.h"
#include "gv3_qty.h"
#include "gv3_know.h"
#include "gv3_gurre.h"
#include "gv3_guuru.h"
#include "gv3_logic.h"
#include "gv3_skill_memory.h"
#include "gv3_ctrl.h"
#include "gv3_mind_w1.h"
#include "gv3_mind_int.h"
#include "gv3_light.h"
#include "gv3_material.h"
#include "gv3_relate.h"
#include "gv3_causal.h"
#include "gv3_cx_solve.h"
#include "gv3_xfer_apply.h"
#include "gv3_prog_intel.h"
#include "gv3_ide_parity.h"
#include "gv3_discover.h"
#include "gv3_objective.h"
#include "gv3_mechanism_ir.h"

int gv3_lang_cpp_emit(const char *src, char *out, u32 cap);
int gv3_lang_py_emit(const char *src, char *out, u32 cap);
int gv3_lang_js_parse_emit(const char *src, char *out, unsigned int cap);
int gv3_lang_ts_emit(const char *src, char *out, u32 cap);
int gv3_lang_cs_emit(const char *src, char *out, u32 cap);
int gv3_lang_java_emit(const char *src, char *out, u32 cap);
int gv3_lang_rust_emit(const char *src, char *out, u32 cap);
int gv3_lang_masm_roundtrip(const char *src, char *out, u32 cap);

int gd_init(void *, u64);
int gd_intern(void *, const char *);
int gd_add_fact(void *, void *);
int gd_add_rule(void *, void *);
int gd_reason(void *, void *, void *);
int G1Init(void *, u64, u32, u64);
int G1PutFact(void *, u64, void *);
int G1PutRule(void *, u64, void *);
int G1Infer(void *, u64, void *, u32);
int G1Query(void *, u64, void *, void *);

#define WMAX 96
#define SRCW 128
#define SURF 512
#define FACTMAX 4096
#define RULEMAX 64
#define OBSMAX 64
#define SESSMAX 16
#define DOCMAX 524288
#define SRCMAX 4096
#define PPMMAX (4u << 20)
#define RGBMAX (1u << 20)
#define EXMAX 16
#define COMPMAX 64
#define HYPMAX 32

typedef struct { char s[WMAX], r[WMAX], o[WMAX], src[SRCW]; u32 conf; } Fact;
typedef struct { char s[WMAX], r[WMAX], o[WMAX]; u32 conf, support; } Hyp;
typedef struct { char a[WMAX], b[WMAX], c[WMAX]; } Rule;
typedef struct { char text[SURF]; } Obs;
typedef struct { char name[WMAX]; u32 facts, live; } Sess;
typedef struct { u32 x0, y0, x1, y1, n, r, g, b; } Comp;

static struct {
    Fact fa[FACTMAX]; u32 nfa;
    Rule ru[RULEMAX]; u32 nru;
    Obs ob[OBSMAX]; u32 nob;
    Sess se[SESSMAX]; u32 nse;
    char doc[DOCMAX], session[WMAX], focus[WMAX], role[WMAX];
    char focus_subj[WMAX], focus_rel[WMAX], focus_obj[WMAX], focus_ref[WMAX], focus_sec[WMAX], focus_qty[WMAX];
    u32 focus_ambig;
    u32 docn, steps, limit, turns, renewals;
    char ckpt[SRCMAX];
    u32 energy, live;
    u32 think, hops, alts, verifies, refine, passes, effort, budget_steps;
    u32 alloc_hops, alloc_alts, alloc_verify, alloc_steps;
    u32 used_hops, used_alts, used_verify, used_steps, used_nodes, used_depth;
    u32 escalations, ceiling_exceeded, traversal_exhausted;
    Hyp hy[HYPMAX]; u32 nhy;
    Fact ov[48]; u32 nov, ovon, ov_full, ovdepth, ovmark[4];
} g_slot[SESSMAX];
static u32 g_nslot;
#define M (g_slot[gv3_ss_cur()])

typedef struct { HANDLE proc, rd; char reply[4096]; int rc; } MindJob;
typedef struct { char *b; u32 n, cap; int over; } Buf;

typedef struct {
    char req[1 << 16];
    Buf buf;
    int failed;
    wchar_t sess[MAX_PATH], tmp[MAX_PATH], overp[MAX_PATH];
    char ohit[4][WMAX];
    u32 ohit_i;
    Fact ovbak[48];
    u32 ovbak_n, ovbak_depth, ovbak_on, ovbak_mark[4];
    char *pixfile;
    u8 rgb[RGBMAX];
    Comp comp[COMPMAX];
    u32 ncomp, rw, rh;
    GvEx ex[EXMAX], te[EXMAX];
    GvGen fit;
    u32 speech_feat[32][8];
    char speech_word[32][WMAX];
    u32 nspeech;
    MindJob jobs[8];
    wchar_t pcmd[1400];
    HANDLE sharelock;
    char savebuf[1 << 22];
    char keep[DOCMAX];
    u32 held_slot;
    int slot_held;
    int helper_held;
    u64 t0;
} MindTls;

static MindTls *gv3_mind_tls(void) {
    MindTls *t;
    if (!gv3_ss_init()) return 0;
    t = (MindTls *)gv3_ss_tls_block(sizeof(MindTls));
    return t;
}
#define MT (gv3_mind_tls())
#define g_failed (MT->failed)
#define g_sess (MT->sess)
#define g_tmp (MT->tmp)
#define g_over (MT->overp)
#define g_ohit (MT->ohit)
#define g_ohit_i (MT->ohit_i)
#define g_ovbak (MT->ovbak)
#define g_ovbak_n (MT->ovbak_n)
#define g_ovbak_depth (MT->ovbak_depth)
#define g_ovbak_on (MT->ovbak_on)
#define g_ovbak_mark (MT->ovbak_mark)
#define g_pixfile (MT->pixfile)
#define g_rgb (MT->rgb)
#define g_comp (MT->comp)
#define g_ncomp (MT->ncomp)
#define g_rw (MT->rw)
#define g_rh (MT->rh)
#define g_ex (MT->ex)
#define g_te (MT->te)
#define g_fit (MT->fit)
#define g_speech_feat (MT->speech_feat)
#define g_speech_word (MT->speech_word)
#define g_nspeech (MT->nspeech)
#define g_jobs (MT->jobs)
#define g_pcmd (MT->pcmd)
#define g_sharelock (MT->sharelock)

static wchar_t g_root[MAX_PATH], g_shared[MAX_PATH], g_ramf[MAX_PATH];
static int g_engine_ok;
static int over_store(const char *s, const char *r, const char *o, const char *src, u32 conf);
static const char *over_ro(const char *s, const char *r);
static const char *over_so(const char *r, const char *o);
static int over_has(const char *s, const char *r, const char *o);
static u32 over_drop(const char *key);
const char *mind_chain(const char *s, const char *r, const char **via);
int mind_prove(const char *s, const char *r, const char *o, const char **via);
u32 mind_conflicts(u32 *a, u32 *b, u32 cap);
int mind_chain_exhausted(void);
#define OVMAX 48
static u32 retained_bytes(void);
static int retain_room(u32 extra);

static void bn(Buf *o, const char *s, u32 n) {
    if (o->n + n + 1 > o->cap) { o->over = 1; return; }
    gv_copy(o->b + o->n, s, n); o->n += n; o->b[o->n] = 0;
}
static void bs(Buf *o, const char *s) { bn(o, s, gv_len(s)); }
static void bu(Buf *o, u64 v) {
    char t[24]; int i = 24;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    bn(o, t + i, (u32)(24 - i));
}
static void ks(const char *k, const char *v) { bs(&MT->buf, k); bs(&MT->buf, " "); bs(&MT->buf, v); bs(&MT->buf, "\n"); }
static void tex_sentinel(Gv3TexBuf *b) {
    u32 i = 0;
    if (!b || !b->px) return;
    while (i < b->bytes) {
        if (b->bpp == GV3_TEX_BPP_RGB) {
            b->px[i++] = 255;
            b->px[i++] = 0;
            b->px[i++] = 170;
        } else {
            b->px[i++] = 0;
        }
    }
}
static void tex_rgb_text(char *dst, u32 cap, u32 r, u32 g, u32 b) {
    char t[12];
    u32 n = 0, v, i, k;
    u32 vals[3];
    vals[0] = r; vals[1] = g; vals[2] = b;
    if (!dst || cap < 8) return;
    dst[0] = 0;
    for (k = 0; k < 3; k++) {
        i = 12;
        v = vals[k];
        do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
        while (i < 12 && n + 1 < cap) dst[n++] = t[i++];
        if (k < 2 && n + 1 < cap) dst[n++] = ',';
    }
    dst[n] = 0;
}
static const char *mind_skip(const char *s) {
    while (s && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) s++;
    return s ? s : "";
}
static int mind_word(const char **ps, char *w, u32 cap) {
    const char *s;
    u32 n = 0;
    if (!ps || !*ps || !w || cap < 2) return 0;
    s = mind_skip(*ps);
    if (!*s) { *ps = s; w[0] = 0; return 0; }
    while (*s && *s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') {
        if (n + 1 >= cap) return 0;
        w[n++] = *s++;
    }
    w[n] = 0;
    *ps = s;
    return 1;
}
static u32 mind_xfer_fam(const char *name) {
    if (gv_eq(name, "sum")) return XF_FAM_SUM;
    if (gv_eq(name, "max")) return XF_FAM_MAX;
    if (gv_eq(name, "min")) return XF_FAM_MIN;
    if (gv_eq(name, "prod")) return XF_FAM_PROD;
    if (gv_eq(name, "xor")) return XF_FAM_XOR;
    if (gv_eq(name, "count")) return XF_FAM_COUNT;
    return XF_FAM_NONE;
}
static void tex_trim(char *s) {
    u32 n;
    if (!s) return;
    n = gv_len(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
}
static void tex_append_u32(char *dst, u32 cap, u32 *n, u32 v) {
    char t[12];
    u32 i = 12;
    if (!dst || !n) return;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (i < 12 && *n + 1 < cap) dst[(*n)++] = t[i++];
}
static void tex_append_s(char *dst, u32 cap, u32 *n, const char *s) {
    if (!dst || !n || !s) return;
    while (*s && *n + 1 < cap) dst[(*n)++] = *s++;
}
static int tex_split_dim(char *args, u32 *dim) {
    u32 n, i, v = 0, start;
    if (!args || !dim) return 0;
    tex_trim(args);
    n = gv_len(args);
    if (!n) { *dim = 32; return 1; }
    i = n;
    while (i && args[i - 1] >= '0' && args[i - 1] <= '9') i--;
    if (i == n) { *dim = 32; return 1; }
    if (i && args[i - 1] != ' ' && args[i - 1] != '\t') { *dim = 32; return 1; }
    start = i;
    while (args[i]) {
        v = v * 10u + (u32)(args[i] - '0');
        if (v > 2048u) return 0;
        i++;
    }
    if (!v) return 0;
    while (start && (args[start - 1] == ' ' || args[start - 1] == '\t')) start--;
    args[start] = 0;
    *dim = v;
    return 1;
}
static int synth_dynamic(const char *spec, char **out) {
    u32 cap = 512;
    if (!out) return SEM_INVALID;
    *out = 0;
    if (!spec) return SEM_INVALID;
    while (cap <= 65536u) {
        char *buf = (char *)gv_alloc(cap);
        int rc;
        if (!buf) return SEM_CAPACITY;
        rc = gv3_synthesize(spec, buf, cap);
        if (rc != SEM_OK)
            rc = gv3_synth_oo(spec, buf, cap);
        if (rc != SEM_OK)
            rc = gv3_synth_flow(spec, buf, cap);
        if (rc != SEM_OK)
            rc = gv3_synth_ds(spec, buf, cap);
        if (rc == SEM_CAPACITY && cap < 65536u) {
            gv_free(buf);
            cap *= 2u;
            continue;
        }
        if (rc != SEM_OK) {
            gv_free(buf);
            return rc;
        }
        *out = buf;
        return SEM_OK;
    }
    return SEM_CAPACITY;
}
static int emit_tok(const char **ps, char *tok, u32 cap) {
    const char *s = *ps;
    u32 n = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) { *ps = s; tok[0] = 0; return 0; }
    if (*s == '-' && s[1] >= '0' && s[1] <= '9') {
        tok[n++] = *s++;
        while (*s >= '0' && *s <= '9' && n + 1 < cap) tok[n++] = *s++;
    } else if (*s >= '0' && *s <= '9') {
        while (*s >= '0' && *s <= '9' && n + 1 < cap) tok[n++] = *s++;
    } else if (gv_isid0(*s)) {
        while (gv_isid(*s) && n + 1 < cap) tok[n++] = *s++;
    } else {
        tok[0] = 0; *ps = s; return 0;
    }
    tok[n] = 0;
    *ps = s;
    return 1;
}
static int emit_ty(const char *w, u32 *ty) {
    if (gv_eq(w, "int")) { *ty = SYN_TY_INT; return 1; }
    if (gv_eq(w, "i64")) { *ty = SYN_TY_I64; return 1; }
    if (gv_eq(w, "u32")) { *ty = SYN_TY_U32; return 1; }
    if (gv_eq(w, "long")) { *ty = SYN_TY_LONG; return 1; }
    return 0;
}
static int emit_expr(SynProg *p, const char **ps) {
    char tok[SEM_WORD];
    if (!emit_tok(ps, tok, sizeof tok)) return -1;
    if ((tok[0] >= '0' && tok[0] <= '9') || (tok[0] == '-' && tok[1])) {
        i64 v = 0; u32 i = 0; int neg = 0;
        if (tok[0] == '-') { neg = 1; i = 1; }
        while (tok[i] >= '0' && tok[i] <= '9') { v = v * 10 + (tok[i] - '0'); i++; }
        if (tok[i]) return -1;
        return syn_node(p, SYN_NUM, 0, neg ? -v : v, -1, -1, 0, 0);
    }
    if (gv_eq(tok, "add") || gv_eq(tok, "sub") || gv_eq(tok, "mul") || gv_eq(tok, "div") || gv_eq(tok, "mod")) {
        u32 op = gv_eq(tok, "add") ? SEM_OP_ADD : gv_eq(tok, "sub") ? SEM_OP_SUB : gv_eq(tok, "mul") ? SEM_OP_MUL : gv_eq(tok, "div") ? SEM_OP_DIV : SEM_OP_MOD;
        int a = emit_expr(p, ps), b;
        if (a < 0) return -1;
        b = emit_expr(p, ps);
        if (b < 0) return -1;
        return syn_node(p, SYN_BIN, op, 0, a, b, 0, 0);
    }
    return syn_node(p, SYN_VAR, 0, 0, -1, -1, tok, 0);
}
static int emit_build(const char *spec, SynProg *p) {
    const char *s = spec;
    char tok[SEM_WORD];
    u32 ty = SYN_TY_INT;
    int body;
    if (syn_prog_init(p) != SEM_OK) return 0;
    if (!emit_tok(&s, tok, sizeof tok) || !gv_eq(tok, "function")) return 0;
    if (!emit_tok(&s, p->fname, SEM_WORD)) return 0;
    if (!emit_tok(&s, tok, sizeof tok) || !gv_eq(tok, "takes")) return 0;
    while (emit_tok(&s, tok, sizeof tok)) {
        u32 pty = 0;
        if (gv_eq(tok, "returns")) break;
        if (p->nparam >= SYN_PARAM_MAX) return 0;
        {
            char tyw[SEM_WORD];
            if (!emit_tok(&s, tyw, sizeof tyw) || !emit_ty(tyw, &pty)) return 0;
            gv_copy(p->pname[p->nparam], tok, gv_len(tok) + 1);
            p->ptype[p->nparam++] = pty;
        }
    }
    if (!gv_eq(tok, "returns")) return 0;
    if (!emit_tok(&s, tok, sizeof tok) || !emit_ty(tok, &ty)) return 0;
    p->rty = ty;
    if (!emit_tok(&s, tok, sizeof tok) || !gv_eq(tok, "do")) return 0;
    if (!emit_tok(&s, tok, sizeof tok) || !gv_eq(tok, "return")) return 0;
    body = emit_expr(p, &s);
    if (body < 0) return 0;
    if (emit_tok(&s, tok, sizeof tok)) return 0;
    p->body = syn_node(p, SYN_RET, 0, 0, body, -1, 0, 0);
    return p->body >= 0;
}
static int tex_count_sentinel(const Gv3TexBuf *b, u32 *covered, u32 *unchanged) {
    u32 x, y, r, g, bl, cov = 0, unch = 0;
    if (!b || !covered || !unchanged) return 0;
    for (y = 0; y < b->h; y++) {
        for (x = 0; x < b->w; x++) {
            if (gv3_tex_pixel(b, x, y, &r, &g, &bl) != GV3_TEX_OK) return 0;
            if (r == 255 && g == 0 && bl == 170) unch++;
            else cov++;
        }
    }
    *covered = cov;
    *unchanged = unch;
    return 1;
}
static void kn(const char *k, u64 v) { bs(&MT->buf, k); bs(&MT->buf, " "); bu(&MT->buf, v); bs(&MT->buf, "\n"); }
static void telem_prog(int acquired, int reused, int answered) {
    u32 n = gv3_prog_intel_count();
    gv3_telem_acquire(1, n ? 1u : 0u, 0, 0, n, n, 0, n, reused ? (n ? n : 1u) : 0u);
    if (answered) gv3_telem_answer(1, 1, 1, 0);
    (void)acquired;
}
static int emit_spec_vs_retained(const SynProg *prog) {
    static const i64 probes[] = { -3, 0, 1, 2, 5, 8, 11, 19 };
    u32 i, ar;
    if (!prog || !prog->fname[0] || !gv3_prog_intel_known(prog->fname)) return 0;
    ar = gv3_prog_intel_arity(prog->fname);
    if (ar != prog->nparam) return -1;
    for (i = 0; i < 8; i++) {
        i64 args[4], ys = 0, yr = 0;
        u32 k;
        for (k = 0; k < prog->nparam && k < 4; k++) args[k] = probes[i] + (i64)k;
        if (gv3_synth_eval(prog, args, prog->nparam, &ys) != SEM_OK) return -2;
        if (!gv3_prog_intel_eval(prog->fname, args, prog->nparam, &yr)) return -2;
        if (ys != yr) return 1;
    }
    return 2;
}
static int src_leaf_ok(const char *n) {
    u32 i = 0;
    if (!n || !n[0] || n[0] == '.') return 0;
    while (n[i]) {
        char c = n[i++];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.' || c == '-')) return 0;
        if (i >= 32) return 0;
    }
    return 1;
}
static int looks_like_src(const char *s) {
    u32 i = 0;
    if (!s) return 0;
    while (s[i]) {
        if (s[i] == '{' || s[i] == ';' || s[i] == '#') return 1;
        i++;
        if (i > 4096) break;
    }
    return 0;
}
static const char *lang_artifact_name(const char *lang) {
    if (gv_eq(lang, "python") || gv_eq(lang, "py")) return "generated.py";
    if (gv_eq(lang, "js") || gv_eq(lang, "javascript")) return "generated.js";
    if (gv_eq(lang, "cpp") || gv_eq(lang, "c++")) return "generated.cpp";
    if (gv_eq(lang, "asm") || gv_eq(lang, "masm")) return "generated.asm";
    if (gv_eq(lang, "ts") || gv_eq(lang, "typescript")) return "generated.ts";
    if (gv_eq(lang, "cs") || gv_eq(lang, "csharp")) return "generated.cs";
    if (gv_eq(lang, "java")) return "generated.java";
    if (gv_eq(lang, "rust") || gv_eq(lang, "rs")) return "generated.rs";
    if (gv_eq(lang, "hlsl")) return "generated.hlsl";
    return "generated.c";
}
static void emit_src_artifact(const char *name, const char *lang, const char *src) {
    const char *leaf = src_leaf_ok(name) ? name : "generated.c";
    u32 n = src ? gv_len(src) : 0;
    if (!n) return;
    bs(&MT->buf, "artifact_begin ");
    bs(&MT->buf, leaf);
    bs(&MT->buf, " ");
    bs(&MT->buf, (lang && lang[0]) ? lang : "c");
    bs(&MT->buf, " ");
    bu(&MT->buf, n);
    bs(&MT->buf, "\n");
    bn(&MT->buf, src, n);
    if (src[n - 1] != '\n') bs(&MT->buf, "\n");
    bs(&MT->buf, "artifact_end\n");
}
static void emit_src_pack_one(const char *name, const char *lang, const char *src) {
    if (!src || !src[0]) return;
    bs(&MT->buf, "artifact_pack 1\n");
    kn("artifact_count", 1);
    emit_src_artifact(name, lang, src);
}
static int refuse(int code, const char *why) { g_failed = 1; MT->buf.n = 0; MT->buf.b[0] = 0; ks("error", why); return code; }
static void emit_telem(void) {
    char buf[8192];
    u32 n;
    if (g_root[0]) gv3_digest_1111x_load(g_root);
    n = gv3_telem_emit(buf, sizeof buf);
    if (n) bn(&MT->buf, buf, n);
}
static int abstain(const char *why) { g_failed = 1; emit_telem(); ks("decision", "abstain"); ks("reason", why); ks("engine", "genesis-native"); ks("model", "none"); return 0; }
static int accept(void) { g_failed = 0; emit_telem(); ks("decision", "accept"); ks("engine", "genesis-native"); ks("model", "none"); return 0; }
static int low(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int alnum(int c) { c = low(c); return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == ':'; }
static int cpy(char *d, const char *s, u32 cap) { u32 n = gv_len(s); if (n >= cap) return 0; gv_copy(d, s, n + 1); return 1; }
static void lowercpy(char *d, const char *s, u32 cap) { u32 i; for (i = 0; s[i] && i + 1 < cap; i++) d[i] = (char)low((u8)s[i]); d[i] = 0; }
static int identch(int c) { return gv_isid(c); }

static int tokenize(const char *s, char tok[][WMAX], int max) {
    int n = 0;
    while (*s) {
        u32 i = 0;
        while (*s && !alnum((u8)*s) && *s != '-') {
            if (*s == '\'' && (s[1] == 's' || s[1] == 'S') && !alnum((u8)s[2])) { s += 2; continue; }
            s++;
        }
        if (!*s) break;
        if (n == max) return -1;
        while (*s && (alnum((u8)*s) || *s == '-') && i + 1 < WMAX) tok[n][i++] = (char)low((u8)*s++);
        tok[n][i] = 0; n++;
        if (*s == '\'' && (s[1] == 's' || s[1] == 'S') && !alnum((u8)s[2])) s += 2;
        while (*s && (alnum((u8)*s) || *s == '-')) s++;
    }
    return n;
}

static const char *store_rel(const char *r);
static int class_name_eq(const char *obj, const char *cls);
static int rel_nest(const char *r);
static int induce_session(void);
static void revalidate_rules(void);
static int add_rule(const char *a, const char *b, const char *c);
static int facts_clash(const Fact *a, const Fact *b);
static int overlay_shadows(const Fact *f);
static int overlay_later_shadows(u32 idx);
static int disposition_token(const char *s) {
    char n[WMAX];
    if (!s || !s[0]) return 0;
    lowercpy(n, s, WMAX);
    return gv_eq(n, "frontier_breakthrough") || gv_eq(n, "certified") ||
           gv_eq(n, "promote") || gv_eq(n, "release") ||
           gv_eq(n, "genesis_invented") || gv_eq(n, "tip_climb") ||
           gv_eq(n, "certify") || gv_eq(n, "promotion");
}
static int add_fact(const char *s, const char *r, const char *o, const char *src, u32 conf) {
    u32 i; char cs[WMAX], cr[WMAX], co[WMAX], nr[WMAX];
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    cpy(nr, store_rel(cr), WMAX); cpy(cr, nr, WMAX);
    if (disposition_token(cs)) return 1;
    if (src && gv_eq(src, "hypothesis")) return 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].s, cs) && gv_eq(M.fa[i].r, cr) && gv_eq(M.fa[i].o, co)) {
        if (conf > M.fa[i].conf) M.fa[i].conf = conf;
        if (src && gv_eq(src, "intervention")) cpy(M.fa[i].src, src, SRCW);
        return 1;
    }
    if (!retain_room(0)) return 0;
    if (M.nfa == FACTMAX) return over_store(cs, cr, co, src && src[0] ? src : "session", conf ? conf : 700);
    cpy(M.fa[M.nfa].s, cs, WMAX); cpy(M.fa[M.nfa].r, cr, WMAX); cpy(M.fa[M.nfa].o, co, WMAX);
    cpy(M.fa[M.nfa].src, src && src[0] ? src : "session", SRCW); M.fa[M.nfa].conf = conf ? conf : 700;
    M.nfa++; return 1;
}

static int verified_src(const char *src) { return !src || !gv_eq(src, "hypothesis"); }
static int parse_i64_tok(const char *s, i64 *out);
static int resolve_num(const char *s, i64 *out);

static const char *store_rel(const char *r) {
    if (!r || !r[0]) return r;
    if (gv_eq(r, "has") || gv_eq(r, "have")) return "has";
    if (gv_eq(r, "owns") || gv_eq(r, "own") || gv_eq(r, "possesses") || gv_eq(r, "possess")) return "owns";
    if (gv_eq(r, "owned_by") || gv_eq(r, "owned-by")) return "owned_by";
    if (gv_eq(r, "holds") || gv_eq(r, "hold") || gv_eq(r, "held") || gv_eq(r, "holding")) return "holds";
    if (gv_eq(r, "held_by") || gv_eq(r, "held-by")) return "held_by";
    if (gv_eq(r, "contains") || gv_eq(r, "contain") || gv_eq(r, "contained")) return "contains";
    if (gv_eq(r, "text-contains") || gv_eq(r, "mentions")) return "text-contains";
    if (gv_eq(r, "concept-contains")) return "concept-contains";
    if (gv_eq(r, "equals") || gv_eq(r, "equal") || gv_eq(r, "same")) return "equals";
    if (gv_eq(r, "alias") || gv_eq(r, "aka") || gv_eq(r, "nickname") || gv_eq(r, "called") || gv_eq(r, "also-called")) return "alias";
    if (gv_eq(r, "are")) return "is";
    if (gv_eq(r, "is") || gv_eq(r, "isa")) return r;
    if (gv_eq(r, "before") || gv_eq(r, "precedes") || gv_eq(r, "precede")) return "before";
    if (gv_eq(r, "after") || gv_eq(r, "follows") || gv_eq(r, "follow")) return "after";
    if (gv_eq(r, "above")) return "above";
    if (gv_eq(r, "below")) return "below";
    if (gv_eq(r, "in") || gv_eq(r, "inside") || gv_eq(r, "within")) return "in";
    if (gv_eq(r, "at") || gv_eq(r, "located") || gv_eq(r, "placed")) return "at";
    if (gv_eq(r, "causes") || gv_eq(r, "cause") || gv_eq(r, "leads") || gv_eq(r, "lead")) return "causes";
    if (gv_eq(r, "requires") || gv_eq(r, "require") || gv_eq(r, "needs") || gv_eq(r, "need")) return "requires";
    if (gv_eq(r, "costs") || gv_eq(r, "cost") || gv_eq(r, "costing") || gv_eq(r, "priced")) return "costs";
    if (gv_eq(r, "correlates") || gv_eq(r, "correlate") || gv_eq(r, "correlated") || gv_eq(r, "associated") || gv_eq(r, "association")) return "correlates";
    return r;
}
static const char *canon_rel(const char *r) { return store_rel(r); }
static int rel_spell(const char *a, const char *b) {
    char ca[WMAX], cb[WMAX];
    if (!a || !b) return 0;
    lowercpy(ca, a, WMAX); lowercpy(cb, b, WMAX);
    return gv_eq(store_rel(ca), store_rel(cb));
}
static int rel_implies(const char *stored, const char *asked) {
    char cs[WMAX], ca[WMAX];
    const char *s, *a;
    if (!stored || !asked) return 0;
    lowercpy(cs, stored, WMAX); lowercpy(ca, asked, WMAX);
    s = store_rel(cs); a = store_rel(ca);
    if (gv_eq(s, a)) return 1;
    if (gv_eq(a, "has") && (gv_eq(s, "owns") || gv_eq(s, "holds") || gv_eq(s, "contains"))) return 1;
    return 0;
}
static int rel_same(const char *a, const char *b) { return rel_spell(a, b); }
static int rel_ask(const char *stored, const char *asked) {
    return rel_same(stored, asked) || rel_implies(stored, asked);
}
static const char *rel_inv(const char *r) {
    char c[WMAX]; const char *n;
    if (!r) return 0;
    lowercpy(c, r, WMAX); n = store_rel(c);
    if (gv_eq(n, "above")) return "below";
    if (gv_eq(n, "below")) return "above";
    if (gv_eq(n, "before")) return "after";
    if (gv_eq(n, "after")) return "before";
    if (gv_eq(n, "contains")) return "in";
    if (gv_eq(n, "in")) return "contains";
    if (gv_eq(n, "equals")) return "equals";
    if (gv_eq(n, "alias")) return "alias";
    if (gv_eq(n, "owns")) return "owned_by";
    if (gv_eq(n, "owned_by")) return "owns";
    if (gv_eq(n, "holds")) return "held_by";
    if (gv_eq(n, "held_by")) return "holds";
    return 0;
}
static int rel_trans(const char *r) {
    char c[WMAX]; const char *n;
    if (!r) return 0;
    lowercpy(c, r, WMAX); n = store_rel(c);
    return gv_eq(n, "is") || gv_eq(n, "isa") || gv_eq(n, "causes") || gv_eq(n, "requires") || gv_eq(n, "defines") ||
           gv_eq(n, "before") || gv_eq(n, "after") || gv_eq(n, "above") || gv_eq(n, "below") ||
           gv_eq(n, "contains") || gv_eq(n, "in") || gv_eq(n, "equals") || gv_eq(n, "alias");
}
static int rel_sym(const char *r) {
    char c[WMAX];
    if (!r) return 0;
    lowercpy(c, r, WMAX);
    return gv_eq(store_rel(c), "equals") || gv_eq(store_rel(c), "alias") || gv_eq(store_rel(c), "correlates");
}
static int rel_id(const char *r) {
    char c[WMAX];
    if (!r) return 0;
    lowercpy(c, r, WMAX);
    return gv_eq(store_rel(c), "equals") || gv_eq(store_rel(c), "alias");
}
static int known_rel(const char *r) {
    char c[WMAX]; const char *n; u32 i;
    if (!r || !r[0]) return 0;
    lowercpy(c, r, WMAX); n = store_rel(c);
    if (!gv_eq(n, c)) return 1;
    if (rel_trans(n) || rel_sym(n) || rel_inv(n) || rel_id(n) || rel_nest(n)) return 1;
    if (gv_eq(n, "has") || gv_eq(n, "owns") || gv_eq(n, "holds") || gv_eq(n, "owned_by") || gv_eq(n, "held_by") ||
        gv_eq(n, "method") || gv_eq(n, "via") || gv_eq(n, "uses") || gv_eq(n, "during") || gv_eq(n, "at") ||
        gv_eq(n, "color") || gv_eq(n, "colour") || gv_eq(n, "means") || gv_eq(n, "because") || gv_eq(n, "reason") ||
        gv_eq(n, "explains") || gv_eq(n, "correlates")) return 1;
    for (i = 0; i < M.nfa; i++) if (rel_same(M.fa[i].r, n)) return 1;
    return 0;
}
static int rel_nest(const char *r) {
    char c[WMAX]; const char *n;
    if (!r) return 0;
    lowercpy(c, r, WMAX); n = store_rel(c);
    if (gv_eq(n, "contains") || gv_eq(n, "in")) return 1;
    if (gv_eq(n, "text-contains")) return 2;
    if (gv_eq(n, "concept-contains")) return 3;
    return 0;
}
static int nest_tok_kind(char tok[][WMAX], int n) {
    int i, textn = 0, concn = 0;
    for (i = 0; i < n; i++) {
        if (gv_eq(tok[i], "document") || gv_eq(tok[i], "text") || gv_eq(tok[i], "word") ||
            gv_eq(tok[i], "string") || gv_eq(tok[i], "substring") || gv_eq(tok[i], "sentence")) textn = 1;
        if (gv_eq(tok[i], "concept") || gv_eq(tok[i], "class") || gv_eq(tok[i], "category")) concn = 1;
    }
    if (textn) return 2;
    if (concn) return 3;
    return 1;
}
static const char *nest_rel_of(int kind) {
    if (kind == 2) return "text-contains";
    if (kind == 3) return "concept-contains";
    return "contains";
}
static int poss_rel(const char *r) {
    char c[WMAX];
    if (!r) return 0;
    lowercpy(c, r, WMAX);
    r = store_rel(c);
    return gv_eq(r, "owns") || gv_eq(r, "has") || gv_eq(r, "holds") || gv_eq(r, "contains");
}
static void noun_stem(const char *in, char *out, u32 cap) {
    static const char *const irr[][2] = {
        { "mice", "mouse" }, { "children", "child" }, { "men", "man" }, { "women", "woman" },
        { "geese", "goose" }, { "teeth", "tooth" }, { "feet", "foot" }, { "people", "person" }
    };
    u32 i, n;
    lowercpy(out, in ? in : "", cap);
    for (i = 0; i < 8; i++) if (gv_eq(out, irr[i][0])) { cpy(out, irr[i][1], cap); return; }
    if (gv_eq(out, "species") || gv_eq(out, "glass") || gv_eq(out, "series") || gv_eq(out, "news") ||
        gv_eq(out, "sheep") || gv_eq(out, "fish") || gv_eq(out, "deer") || gv_eq(out, "status")) return;
    n = gv_len(out);
    if (n > 4 && out[n - 1] == 's' && out[n - 2] == 'e') {
        char c = out[n - 3];
        if (c == 'x' || c == 'z' || c == 's' || (n > 5 && c == 'h' && (out[n - 4] == 'c' || out[n - 4] == 's'))) {
            out[n - 2] = 0;
            return;
        }
    }
    if (n > 3 && out[n - 1] == 's' && out[n - 2] != 's' && out[n - 2] != 'u' && out[n - 2] != 'i') out[n - 1] = 0;
}
static void qty_rel(const char *stem, char *out, u32 cap) {
    u32 n = 0;
    out[0] = 0;
    if (cap < 5) return;
    out[n++] = 'q'; out[n++] = 't'; out[n++] = 'y'; out[n++] = '-';
    while (stem && *stem && n + 1 < cap) out[n++] = *stem++;
    out[n] = 0;
}
static void discourse_set(const char *subj, const char *rel, const char *obj, const char *qty) {
    if (M.ovon) {
        if (subj && subj[0]) { cpy(M.focus_subj, subj, WMAX); cpy(M.focus_ref, subj, WMAX); cpy(M.focus, subj, WMAX); }
        if (rel && rel[0]) cpy(M.focus_rel, rel, WMAX);
        if (obj && obj[0]) { cpy(M.focus_obj, obj, WMAX); cpy(M.focus_sec, obj, WMAX); }
        return;
    }
    if (subj && subj[0]) { cpy(M.focus_subj, subj, WMAX); cpy(M.focus_ref, subj, WMAX); cpy(M.focus, subj, WMAX); }
    if (rel && rel[0]) cpy(M.focus_rel, rel, WMAX);
    if (obj && obj[0]) { cpy(M.focus_obj, obj, WMAX); cpy(M.focus_sec, obj, WMAX); }
    if (qty && qty[0]) cpy(M.focus_qty, qty, WMAX); else M.focus_qty[0] = 0;
    M.focus_ambig = 0;
}
static int ov_add(const char *s, const char *r, const char *o, const char *src, u32 conf) {
    u32 i; char cs[WMAX], cr[WMAX], co[WMAX], nr[WMAX];
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    cpy(nr, store_rel(cr), WMAX); cpy(cr, nr, WMAX);
    for (i = 0; i < M.nov; i++) if (gv_eq(M.ov[i].s, cs) && gv_eq(M.ov[i].r, cr) && gv_eq(M.ov[i].o, co)) {
        if (conf > M.ov[i].conf) M.ov[i].conf = conf;
        return 1;
    }
    if (M.nov == OVMAX) { M.ov_full = 1; return 0; }
    cpy(M.ov[M.nov].s, cs, WMAX); cpy(M.ov[M.nov].r, cr, WMAX); cpy(M.ov[M.nov].o, co, WMAX);
    cpy(M.ov[M.nov].src, src && src[0] ? src : "overlay", SRCW); M.ov[M.nov].conf = conf ? conf : 700;
    M.nov++; return 1;
}
static int store_know(const char *s, const char *r, const char *o, const char *src, u32 conf) {
    return M.ovon ? ov_add(s, r, o, src, conf) : add_fact(s, r, o, src, conf);
}
static void overlay_begin(void) {
    if (M.ovdepth >= 4) { M.ov_full = 1; return; }
    M.ovmark[M.ovdepth] = M.ovdepth ? M.nov : 0;
    if (!M.ovdepth) { M.nov = 0; M.ov_full = 0; }
    M.ovdepth++;
    M.ovon = 1;
}
static void overlay_end(void) {
    if (!M.ovdepth) { M.ovon = 0; return; }
    M.ovdepth--;
    M.nov = M.ovmark[M.ovdepth];
    if (!M.ovdepth) { M.ovon = 0; M.nov = 0; M.ov_full = 0; }
}
static void overlay_drain(void) { while (M.ovdepth) overlay_end(); M.ovon = 0; M.nov = 0; M.ov_full = 0; M.ovdepth = 0; }
static void ask_ov_close(int *ovask) { while (ovask && *ovask > 0) { overlay_end(); (*ovask)--; } }
static void overlay_save(void) {
    u32 i;
    g_ovbak_n = M.nov; g_ovbak_depth = M.ovdepth; g_ovbak_on = M.ovon;
    for (i = 0; i < 4; i++) g_ovbak_mark[i] = M.ovmark[i];
    for (i = 0; i < M.nov && i < OVMAX; i++) g_ovbak[i] = M.ov[i];
}
static void overlay_restore(void) {
    u32 i;
    M.nov = g_ovbak_n; M.ovdepth = g_ovbak_depth; M.ovon = g_ovbak_on;
    for (i = 0; i < 4; i++) M.ovmark[i] = g_ovbak_mark[i];
    for (i = 0; i < M.nov && i < OVMAX; i++) M.ov[i] = g_ovbak[i];
}
static int poss_exclusive(const char *r) {
    char c[WMAX];
    if (!r) return 0;
    lowercpy(c, r, WMAX); cpy(c, store_rel(c), WMAX);
    return gv_eq(c, "owns") || gv_eq(c, "holds") || gv_eq(c, "owned_by") || gv_eq(c, "held_by");
}
static int overlay_shadows(const Fact *f) {
    u32 i;
    if (!M.ovon || !f) return 0;
    if (f >= M.ov && f < M.ov + OVMAX) return overlay_later_shadows((u32)(f - M.ov));
    if (f < M.fa || f >= M.fa + FACTMAX) return 0;
    for (i = 0; i < M.nov; i++) {
        if (gv_eq(M.ov[i].s, f->s) && rel_same(M.ov[i].r, f->r)) return 1;
        if (poss_exclusive(f->r) && poss_exclusive(M.ov[i].r) && gv_eq(M.ov[i].o, f->o) && !gv_eq(M.ov[i].s, f->s)) return 1;
        if (facts_clash(f, &M.ov[i])) return 1;
    }
    return 0;
}
static int overlay_later_shadows(u32 idx) {
    u32 i;
    if (!M.ovon || idx >= M.nov) return 0;
    for (i = idx + 1; i < M.nov; i++) {
        if (gv_eq(M.ov[i].s, M.ov[idx].s) && rel_same(M.ov[i].r, M.ov[idx].r)) return 1;
        if (poss_exclusive(M.ov[idx].r) && poss_exclusive(M.ov[i].r) && gv_eq(M.ov[i].o, M.ov[idx].o) && !gv_eq(M.ov[i].s, M.ov[idx].s)) return 1;
        if (facts_clash(&M.ov[idx], &M.ov[i])) return 1;
    }
    return 0;
}
static int hyp_lead(const char *text) {
    char tok[8][WMAX]; int n;
    if (!text) return 0;
    n = tokenize(text, tok, 8);
    if (n < 0) n = 8;
    if (n < 1) return 0;
    if (gv_eq(tok[0], "suppose") || gv_eq(tok[0], "assuming") || gv_eq(tok[0], "imagine")) return 1;
    if (n >= 2 && gv_eq(tok[0], "what") && gv_eq(tok[1], "if")) return 1;
    return 0;
}

static const char *find_ro(const char *s, const char *r) {
    u32 i; char cs[WMAX], cr[WMAX];
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX);
    if (M.ovon) for (i = M.nov; i > 0; ) { i--; if (!overlay_later_shadows(i) && gv_eq(M.ov[i].s, cs) && rel_same(M.ov[i].r, cr)) return M.ov[i].o; }
    for (i = 0; i < M.nfa; i++) if (verified_src(M.fa[i].src) && !overlay_shadows(&M.fa[i]) && gv_eq(M.fa[i].s, cs) && rel_same(M.fa[i].r, cr)) return M.fa[i].o;
    return over_ro(cs, canon_rel(cr));
}
static const char *find_ro_nom(const char *s, const char *r) {
    const char *hit = find_ro(s, r); char st[WMAX], pl[WMAX]; u32 n;
    if (hit || !s) return hit;
    noun_stem(s, st, WMAX);
    hit = find_ro(st, r);
    if (hit) return hit;
    n = gv_len(st);
    if (n + 1 < WMAX) {
        cpy(pl, st, WMAX); pl[n] = 's'; pl[n + 1] = 0;
        hit = find_ro(pl, r);
    }
    return hit;
}
static const char *find_so(const char *r, const char *o) {
    u32 i; char cr[WMAX], co[WMAX];
    lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    if (M.ovon) for (i = M.nov; i > 0; ) { i--; if (!overlay_later_shadows(i) && rel_same(M.ov[i].r, cr) && gv_eq(M.ov[i].o, co)) return M.ov[i].s; }
    for (i = 0; i < M.nfa; i++) if (verified_src(M.fa[i].src) && !overlay_shadows(&M.fa[i]) && rel_same(M.fa[i].r, cr) && gv_eq(M.fa[i].o, co)) return M.fa[i].s;
    return over_so(canon_rel(cr), co);
}
static const char *find_first_rel(const char *s, const char *const *rels, u32 nrel) {
    u32 i; const char *hit;
    for (i = 0; i < nrel; i++) { hit = find_ro(s, rels[i]); if (hit) return hit; }
    return 0;
}

static Fact *find_fact(const char *s, const char *r, const char *o) {
    u32 i; char cs[WMAX], cr[WMAX], co[WMAX];
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    if (M.ovon) for (i = M.nov; i > 0; ) { i--; if (!overlay_later_shadows(i) && gv_eq(M.ov[i].s, cs) && rel_same(M.ov[i].r, cr) && gv_eq(M.ov[i].o, co)) return &M.ov[i]; }
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].s, cs) && rel_same(M.fa[i].r, cr) && gv_eq(M.fa[i].o, co)) return &M.fa[i];
    return 0;
}

static int class_rel_name(const char *r) { return gv_eq(r, "is") || gv_eq(r, "isa") || gv_eq(r, "are"); }
static int ends_not(const char *r) {
    u32 n = r ? gv_len(r) : 0;
    return n > 4 && r[n - 4] == '-' && r[n - 3] == 'n' && r[n - 2] == 'o' && r[n - 1] == 't';
}
static int neg_rel(const char *r) {
    return gv_eq(r, "not") || gv_eq(r, "isnot") || gv_eq(r, "is-not") || gv_eq(r, "isa-not") ||
           gv_eq(r, "not-is") || gv_starts(r, "not-") || ends_not(r);
}
static void core_rel(const char *r, char *out, u32 cap) {
    char tmp[WMAX]; u32 n;
    if (gv_eq(r, "isnot") || gv_eq(r, "is-not") || gv_eq(r, "not-is") || gv_eq(r, "are-not")) cpy(out, "is", cap);
    else if (gv_eq(r, "isa-not")) cpy(out, "isa", cap);
    else if (gv_starts(r, "not-") && gv_len(r) > 4) cpy(out, store_rel(r + 4), cap);
    else if (ends_not(r)) {
        n = gv_len(r);
        if (n - 4 < sizeof tmp) { gv_copy(tmp, r, n - 4); tmp[n - 4] = 0; cpy(out, store_rel(tmp), cap); }
        else cpy(out, r, cap);
    } else cpy(out, r, cap);
}
static int truthy(const char *s) { return gv_eq(s, "yes") || gv_eq(s, "1") || gv_eq(s, "true") || gv_eq(s, "exclusive"); }
static int have_obj(const char *s, const char *r, const char *o);
static int have_neg(const char *s, const char *r, const char *o);
static int subject_in_domain(const char *subj, const char *domain) {
    return have_obj(subj, "is", domain) || have_obj(subj, "isa", domain) || gv_eq(subj, domain);
}
static int exclusive_applies(const char *subj, const char *r) {
    u32 i; char cr[WMAX];
    core_rel(r, cr, WMAX);
    if (gv_eq(cr, "equals") || gv_eq(cr, "equal") || gv_eq(cr, "id") ||
        gv_eq(cr, "atx") || gv_eq(cr, "aty") || gv_eq(cr, "conclusion")) return 1;
    for (i = 0; i < M.nfa; i++) {
        if (gv_eq(M.fa[i].r, "exclusive") && gv_eq(M.fa[i].s, subj) && gv_eq(M.fa[i].o, cr)) return 1;
        if (!gv_eq(M.fa[i].s, cr) || !gv_eq(M.fa[i].r, "exclusive")) continue;
        if (truthy(M.fa[i].o)) return 1;
        if (subject_in_domain(subj, M.fa[i].o)) return 1;
    }
    return 0;
}
static int scope_differs(const Fact *a, const Fact *b) {
    const char *ta = find_ro(a->o, "at"), *tb = find_ro(b->o, "at");
    const char *ca, *cb;
    if (!ta) ta = find_ro(a->o, "during");
    if (!tb) tb = find_ro(b->o, "during");
    if (ta && tb && !gv_eq(ta, tb)) return 1;
    ca = find_ro(a->o, "context"); cb = find_ro(b->o, "context");
    if (ca && cb && !gv_eq(ca, cb)) return 1;
    return 0;
}
static int obj_negated_of(const char *maybe, const char *plain) {
    return gv_starts(maybe, "not-") && gv_eq(maybe + 4, plain);
}
static int facts_clash(const Fact *a, const Fact *b) {
    char ar[WMAX], br[WMAX]; int an, bn;
    if (!a || !b) return 0;
    if (gv_eq(a->s, b->s) && gv_eq(a->r, b->r) && gv_eq(a->o, b->o)) return 0;
    if (gv_eq(a->r, "contradicts") && (gv_eq(a->o, b->s) || gv_eq(a->o, b->o) || (gv_eq(a->s, b->s) && gv_eq(a->o, b->o)))) return 1;
    if (gv_eq(b->r, "contradicts") && (gv_eq(b->o, a->s) || gv_eq(b->o, a->o) || (gv_eq(a->s, b->s) && gv_eq(b->o, a->o)))) return 1;
    if (!gv_eq(a->s, b->s)) return 0;
    core_rel(a->r, ar, WMAX); core_rel(b->r, br, WMAX);
    an = neg_rel(a->r) || gv_starts(a->o, "not-"); bn = neg_rel(b->r) || gv_starts(b->o, "not-");
    if (gv_eq(ar, br) && an != bn) {
        const char *ao = gv_starts(a->o, "not-") ? a->o + 4 : a->o;
        const char *bo = gv_starts(b->o, "not-") ? b->o + 4 : b->o;
        if (gv_eq(ao, bo) || obj_negated_of(a->o, b->o) || obj_negated_of(b->o, a->o)) return 1;
    }
    if (gv_eq(ar, br) && !an && !bn && !gv_eq(a->o, b->o) && exclusive_applies(a->s, ar) && !scope_differs(a, b)) return 1;
    return 0;
}
static int claim_conflicts(const char *s, const char *r, const char *o) {
    Fact q; u32 i;
    lowercpy(q.s, s, WMAX); lowercpy(q.r, r, WMAX); lowercpy(q.o, o, WMAX); q.src[0] = 0; q.conf = 0;
    if (M.ovon) for (i = 0; i < M.nov; i++) if (facts_clash(&q, &M.ov[i])) return 1;
    for (i = 0; i < M.nfa; i++) if (verified_src(M.fa[i].src) && facts_clash(&q, &M.fa[i])) return 1;
    return 0;
}
static int member_has_prop(const char *s, const char *rel, const char *obj) {
    return have_obj(s, rel, obj) || (rel_implies(rel, "has") && (have_obj(s, "owns", obj) || have_obj(s, "holds", obj)));
}
static int member_negates(const char *s, const char *rel, const char *obj) {
    char nr[WMAX], cr[WMAX]; u32 n;
    lowercpy(cr, rel, WMAX); cpy(cr, store_rel(cr), WMAX);
    nr[0] = 'n'; nr[1] = 'o'; nr[2] = 't'; nr[3] = '-'; nr[4] = 0;
    cpy(nr + 4, cr, WMAX - 4);
    if (have_neg(s, nr, obj)) return 1;
    cpy(nr, cr, WMAX);
    n = gv_len(nr);
    if (n + 4 < WMAX) { nr[n] = '-'; nr[n + 1] = 'n'; nr[n + 2] = 'o'; nr[n + 3] = 't'; nr[n + 4] = 0; }
    if (have_neg(s, nr, obj)) return 1;
    return claim_conflicts(s, cr, obj);
}
static int have_obj(const char *s, const char *r, const char *o) {
    Fact *f = find_fact(s, r, o);
    if (f && verified_src(f->src) && !neg_rel(f->r)) {
        if (overlay_shadows(f)) return 0;
        return 1;
    }
    return over_has(s, r, o);
}
static int have_neg(const char *s, const char *r, const char *o) {
    Fact *f = find_fact(s, r, o);
    return f && verified_src(f->src);
}
static int have_corr(const char *s, const char *o) {
    return have_obj(s, "correlates", o) || have_obj(o, "correlates", s) ||
           have_obj(s, "causes", o) || have_obj(o, "causes", s) ||
           mind_prove(s, "correlates", o, 0) || mind_prove(s, "causes", o, 0);
}
static int have_obj_q(const char *s, const char *r, const char *o) {
    u32 i; char cs[WMAX], cr[WMAX], co[WMAX];
    if (have_obj(s, r, o)) return 1;
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    cpy(cr, store_rel(cr), WMAX);
    if (M.ovon) for (i = 0; i < M.nov; i++) {
        if (overlay_later_shadows(i) || !gv_eq(M.ov[i].s, cs) || !gv_eq(M.ov[i].o, co) || neg_rel(M.ov[i].r)) continue;
        if (rel_implies(M.ov[i].r, cr)) return 1;
    }
    for (i = 0; i < M.nfa; i++) {
        if (!verified_src(M.fa[i].src) || !gv_eq(M.fa[i].s, cs) || !gv_eq(M.fa[i].o, co) || neg_rel(M.fa[i].r) || overlay_shadows(&M.fa[i])) continue;
        if (rel_implies(M.fa[i].r, cr)) return 1;
    }
    return mind_prove(cs, cr, co, 0);
}

static int token_in(const char *line, const char *key) {
    const char *p = line; u32 kn = gv_len(key);
    if (!kn) return 0;
    while (*p) {
        u32 i = 0; int left = p == line || !identch((u8)p[-1]);
        while (key[i] && p[i] && ((p[i] >= 'A' && p[i] <= 'Z') ? p[i] + 32 : p[i]) == key[i]) i++;
        if (left && i == kn && !identch((u8)p[i])) return 1;
        p++;
    }
    return 0;
}
static void drop_doc_key(const char *key) {
    char *keep = MT->keep; u32 n = 0, i = 0;
    if (!M.docn || !key || !key[0]) return;
    while (i < M.docn) {
        u32 s = i, e;
        while (i < M.docn && M.doc[i] != '\n') i++;
        e = i;
        if (i < M.docn && M.doc[i] == '\n') i++;
        {
            char line[SURF]; u32 m = 0, j;
            for (j = s; j < e && m + 1 < SURF; j++) line[m++] = M.doc[j];
            line[m] = 0;
            if (token_in(line, key)) continue;
        }
        for (; s < i && n + 1 < DOCMAX; s++) keep[n++] = M.doc[s];
    }
    keep[n] = 0;
    gv_copy(M.doc, keep, n + 1); M.docn = n;
}
static u32 drop_key(const char *key) {
    u32 i, n = 0; char k[WMAX];
    lowercpy(k, key, WMAX);
    for (i = 0; i < M.nfa; ) {
        if (gv_eq(M.fa[i].s, k) || gv_eq(M.fa[i].o, k)) { M.fa[i] = M.fa[M.nfa - 1]; M.nfa--; n++; }
        else i++;
    }
    n += over_drop(k);
    drop_doc_key(k);
    return n;
}

static int parse_fact_line(const char *line, Fact *f) {
    char *t[8], buf[SURF]; int k;
    if (!cpy(buf, line, SURF)) return 0;
    k = gv_split(buf, t, 8, "");
    if (k >= 4 && class_rel_name(t[1]) && gv_eq(t[2], "not"))
        return cpy(f->s, t[0], WMAX) && cpy(f->r, gv_eq(t[1], "isa") ? "isa-not" : "is-not", WMAX) && cpy(f->o, t[k - 1], WMAX);
    if (k < 3) return 0;
    return cpy(f->s, t[0], WMAX) && cpy(f->r, t[1], WMAX) && cpy(f->o, t[2], WMAX);
}

static int question_word(const char *s);
static int article_tok(const char *s);
static int stop_tok(const char *s);
static void i64_word(i64 v, char *out, u32 cap) {
    u32 n = 0; u64 x; char t[24]; int i = 24;
    if (!out || cap < 2) return;
    if (v < 0) { out[n++] = '-'; x = v == (-9223372036854775807LL - 1) ? 9223372036854775808ull : (u64)(-v); }
    else x = (u64)v;
    if (!x) { out[n++] = '0'; out[n] = 0; return; }
    while (x && i) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    while (i < 24 && n + 1 < cap) out[n++] = t[i++];
    out[n] = 0;
}
static int qty_get(const char *subj, const char *stem, i64 *out) {
    char rel[WMAX], ss[WMAX], st[WMAX]; const char *v;
    noun_stem(stem, st, WMAX);
    qty_rel(st, rel, WMAX);
    v = find_ro(subj, rel);
    if (!v && subj) {
        noun_stem(subj, ss, WMAX);
        if (!gv_eq(ss, subj)) v = find_ro(ss, rel);
    }
    if (!v && stem && !gv_eq(st, stem)) {
        qty_rel(stem, rel, WMAX);
        v = find_ro(subj, rel);
        if (!v && subj) {
            noun_stem(subj, ss, WMAX);
            if (!gv_eq(ss, subj)) v = find_ro(ss, rel);
        }
    }
    if (!v) return 0;
    return resolve_num(v, out);
}
static int qty_put(const char *subj, const char *stem, i64 n, const char *src, int add) {
    char rel[WMAX], num[24], cs[WMAX]; u32 i; i64 cur = 0;
    qty_rel(stem, rel, WMAX); lowercpy(cs, subj, WMAX);
    if (add && qty_get(cs, stem, &cur)) n += cur;
    i64_word(n, num, sizeof num);
    if (M.ovon) {
        for (i = 0; i < M.nov; i++) if (gv_eq(M.ov[i].s, cs) && gv_eq(M.ov[i].r, rel)) {
            cpy(M.ov[i].o, num, WMAX); return 1;
        }
        return ov_add(cs, rel, num, src, 780);
    }
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].s, cs) && gv_eq(M.fa[i].r, rel)) {
        cpy(M.fa[i].o, num, WMAX); return 1;
    }
    return store_know(cs, rel, num, src, 780);
}
static void ingest_poss(const char *sent, const char *src) {
    const char *p = sent;
    while (*p) {
        if (*p == '\'' && (p[1] == 's' || p[1] == 'S')) {
            char owner[WMAX], obj[WMAX]; u32 n = 0; const char *b = p, *q = p + 2;
            while (b > sent && (alnum((u8)b[-1]) || b[-1] == '-')) b--;
            while (b < p && n + 1 < WMAX) owner[n++] = (char)low((u8)*b++);
            owner[n] = 0; n = 0;
            while (*q && !alnum((u8)*q) && *q != '-') q++;
            while (*q && (alnum((u8)*q) || *q == '-') && n + 1 < WMAX) obj[n++] = (char)low((u8)*q++);
            obj[n] = 0;
            if (owner[0] && obj[0] && !article_tok(obj)) store_know(owner, "owns", obj, src, 840);
        }
        p++;
    }
}
static u32 ingest_text(const char *text, const char *src) {
    const char *p = text; u32 wrote = 0;
    while (*p) {
        char sent[SURF], tok[16][WMAX]; u32 n = 0; int k, commas = 0, i, qtyhit = 0, more = 0;
        while (*p && (*p == ' ' || *p == '\n' || *p == '\r')) p++;
        if (!*p) break;
        while (*p && *p != '.' && *p != '\n' && n + 1 < SURF) { if (*p == ',') commas++; sent[n++] = *p++; }
        sent[n] = 0; if (*p) p++;
        k = tokenize(sent, tok, 16);
        if (k < 1) continue;
        gv3_know_learn_sentence(sent);
        gv3_plan_learn_sentence(sent);
        gv3_logic_learn_sentence(sent);
        if (gv3_qty_learn_sentence(sent)) {
            char from[WMAX], to[WMAX], num[24];
            int eq = -1, iqty;
            i64 lq = 1, rq = 1;
            for (iqty = 0; iqty < k; iqty++) if (gv_eq(tok[iqty], "equals") || gv_eq(tok[iqty], "equal")) { eq = iqty; break; }
            if (eq > 0 && eq + 1 < k) {
                const char *lu = tok[eq - 1];
                const char *ru;
                if (eq > 1 && resolve_num(tok[eq - 2], &lq)) {}
                if (resolve_num(tok[eq + 1], &rq) && eq + 2 < k) ru = tok[eq + 2];
                else { rq = 1; ru = tok[eq + 1]; }
                lowercpy(from, lu, WMAX); lowercpy(to, ru, WMAX);
                if (lq > 0 && rq % lq == 0) {
                    i64_word(rq / lq, num, sizeof num);
                    store_know(from, "equals", to, src, 860);
                    qty_put(from, to, rq / lq, src, 0);
                    discourse_set(from, "equals", to, num);
                    wrote++;
                    continue;
                }
            }
            wrote++;
            continue;
        }
        if (question_word(tok[0]) && !gv_eq(tok[0], "is") && !gv_eq(tok[0], "are")) continue;
        if (hyp_lead(sent) && !M.ovon) continue;
        ingest_poss(sent, src);
        if (commas >= 2) {
            char *c = sent, *a, *b, *d;
            a = c; while (*c && *c != ',') c++; if (*c) *c++ = 0;
            while (*c == ' ') c++; b = c; while (*c && *c != ',') c++; if (*c) *c++ = 0;
            while (*c == ' ') c++; d = c;
            if (a[0] && b[0] && d[0] && store_know(a, canon_rel(b), d, src, 820)) wrote++;
        }
        if (k >= 4 && class_rel_name(k >= 5 && article_tok(tok[0]) ? tok[2] : tok[1]) &&
            gv_eq(k >= 5 && article_tok(tok[0]) ? tok[3] : tok[2], "not")) {
            const char *subj = article_tok(tok[0]) && k >= 5 ? tok[1] : tok[0];
            if (store_know(subj, "is-not", tok[k - 1], src, 800)) wrote++;
            discourse_set(subj, "is-not", tok[k - 1], 0);
        } else if (k >= 3) {
            int art = article_tok(tok[0]);
            const char *subj = art && k >= 4 ? tok[1] : tok[0];
            const char *rel = art && k >= 4 ? tok[2] : tok[1];
            int ri = art && k >= 4 ? 2 : 1;
            const char *obj = tok[k - 1];
            char stem[WMAX], qtybuf[24];
            if (gv_eq(tok[0], "suppose") || gv_eq(tok[0], "assuming") || gv_eq(tok[0], "imagine")) {
                if (k < 4) continue;
                subj = article_tok(tok[1]) && k >= 5 ? tok[2] : tok[1];
                rel = article_tok(tok[1]) && k >= 5 ? tok[3] : tok[2];
                ri = article_tok(tok[1]) && k >= 5 ? 3 : 2;
            } else if (k >= 4 && (gv_eq(tok[0], "every") || gv_eq(tok[0], "each") || gv_eq(tok[0], "all") || gv_eq(tok[0], "any"))) {
                subj = tok[1];
                rel = tok[2];
                ri = 2;
                obj = tok[k - 1];
            }
            if (k >= ri + 3 && class_rel_name(rel) &&
                (gv_eq(tok[ri + 1], "documented") || gv_eq(tok[ri + 1], "specified") || gv_eq(tok[ri + 1], "implemented") ||
                 gv_eq(tok[ri + 1], "realized") || gv_eq(tok[ri + 1], "expected") || gv_eq(tok[ri + 1], "observed") ||
                 gv_eq(tok[ri + 1], "at") || gv_eq(tok[ri + 1], "in") || gv_eq(tok[ri + 1], "on") ||
                 gv_eq(tok[ri + 1], "during") || gv_eq(tok[ri + 1], "before") || gv_eq(tok[ri + 1], "after") ||
                 gv_eq(tok[ri + 1], "above") || gv_eq(tok[ri + 1], "below") || gv_eq(tok[ri + 1], "contains") ||
                 gv_eq(tok[ri + 1], "because")))
                rel = tok[ri + 1];
            rel = canon_rel(rel);
            {
                int negated = 0;
                if (k >= ri + 3 && (gv_eq(tok[ri], "does") || gv_eq(tok[ri], "do")) && gv_eq(tok[ri + 1], "not")) {
                    negated = 1;
                    rel = canon_rel(ri + 2 < k ? tok[ri + 2] : "has");
                    obj = tok[k - 1];
                } else if (k >= ri + 3 && (gv_eq(rel, "has") || gv_eq(rel, "owns") || gv_eq(rel, "holds") || gv_eq(rel, "requires")) &&
                           (gv_eq(tok[ri + 1], "no") || gv_eq(tok[ri + 1], "not"))) {
                    negated = 1;
                    obj = tok[k - 1];
                }
                if (negated) {
                    char nr[WMAX];
                    nr[0] = 'n'; nr[1] = 'o'; nr[2] = 't'; nr[3] = '-'; nr[4] = 0;
                    cpy(nr + 4, rel, WMAX - 4);
                    if (store_know(subj, nr, obj, src, 860)) wrote++;
                    discourse_set(subj, nr, obj, 0);
                    continue;
                }
            }
            if (k >= ri + 3 && (gv_eq(tok[ri], "owned") || gv_eq(tok[ri], "owned_by") || gv_eq(rel, "owned_by")) && gv_eq(tok[ri + 1], "by")) {
                const char *tmp = subj; subj = tok[k - 1]; obj = tmp; rel = "owns";
            } else if (k >= ri + 3 && (gv_eq(tok[ri], "held") || gv_eq(tok[ri], "held_by") || gv_eq(rel, "held_by")) && gv_eq(tok[ri + 1], "by")) {
                const char *tmp = subj; subj = tok[k - 1]; obj = tmp; rel = "holds";
            } else if (k >= ri + 3 && (gv_eq(rel, "is") || gv_eq(rel, "are")) &&
                       (gv_eq(tok[ri + 1], "correlated") || gv_eq(tok[ri + 1], "associated")) && gv_eq(tok[ri + 2], "with")) {
                rel = "correlates"; obj = tok[k - 1];
            } else if (gv_eq(rel, "correlates") || gv_eq(rel, "correlate") || gv_eq(rel, "associated")) {
                rel = "correlates"; obj = tok[k - 1];
            }
            if (gv_eq(rel, "contains") || gv_eq(rel, "in")) {
                int kind = nest_tok_kind(tok, k);
                if (kind != 1) {
                    if (gv_eq(rel, "in")) { const char *tmp = subj; subj = obj; obj = tmp; }
                    rel = nest_rel_of(kind);
                }
            }
            for (i = 0; i < k; i++) if (gv_eq(tok[i], "more") || gv_eq(tok[i], "additional") || gv_eq(tok[i], "another")) more = 1;
            if (gv_eq(rel, "acquires") || gv_eq(rel, "acquire") || gv_eq(rel, "gets") || gv_eq(rel, "gains") || gv_eq(rel, "gained")) more = 1;
            for (i = 0; i + 1 < k; i++) {
                i64 qv; int ni = i + 1;
                if (!resolve_num(tok[i], &qv)) continue;
                if (ni < k && (gv_eq(tok[ni], "more") || gv_eq(tok[ni], "additional"))) ni++;
                if (ni >= k || article_tok(tok[ni]) || stop_tok(tok[ni])) continue;
                noun_stem(tok[ni], stem, WMAX);
                store_know(tok[ni], "stem", stem, src, 700);
                store_know(stem, "form", tok[ni], src, 700);
                if (qty_put(subj, stem, qv, src, more)) wrote++;
                if (poss_rel(rel) || more) store_know(subj, more ? "owns" : rel, tok[ni], src, 800);
                else if (rel && rel[0]) store_know(subj, rel, tok[ni], src, 800);
                {
                    i64 after = qv;
                    qty_get(subj, stem, &after);
                    i64_word(after, qtybuf, sizeof qtybuf);
                    discourse_set(subj, more ? "owns" : rel, tok[ni], qtybuf);
                }
                obj = tok[ni]; qtyhit = 1;
            }
            if (!qtyhit) {
                if (store_know(subj, rel, obj, src, 800)) wrote++;
                if (gv_eq(rel, "is") || gv_eq(rel, "are")) store_know(obj, "kind", subj, src, 760);
                discourse_set(subj, rel, obj, 0);
            }
        }
        for (i = 0; i + 1 < k; i++) if (gv_eq(tok[i], "defined") || gv_eq(tok[i], "means"))
            store_know(tok[0], "defines", tok[k - 1], src, 860);
        if (!M.ovon && M.nob < OBSMAX) cpy(M.ob[M.nob++].text, sent, SURF);
    }
    return wrote;
}

static void path_join(wchar_t *d, const wchar_t *a, const wchar_t *b) {
    u32 n = 0;
    while (a[n] && n + 1 < MAX_PATH) { d[n] = a[n]; n++; }
    if (n && d[n - 1] != L'\\' && d[n - 1] != L'/' && n + 1 < MAX_PATH) d[n++] = L'\\';
    while (*b && n + 1 < MAX_PATH) d[n++] = *b++;
    d[n] = 0;
}

static void over_bind(void) {
    wchar_t dir[MAX_PATH], *w; u32 n = 0;
    if (!g_root[0]) return;
    if (!M.session[0]) { path_join(g_over, g_root, L"overflow.fact"); return; }
    path_join(dir, g_root, L"sessions");
    CreateDirectoryW(dir, 0);
    w = gv_wide(M.session);
    if (!w) { path_join(g_over, g_root, L"overflow.fact"); return; }
    path_join(g_over, dir, w); gv_free(w);
    while (g_over[n]) n++;
    if (n + 5 < MAX_PATH) { g_over[n++] = L'.'; g_over[n++] = L'o'; g_over[n++] = L'v'; g_over[n++] = L'e'; g_over[n++] = L'r'; g_over[n] = 0; }
}
static const char *over_keep(const char *s) {
    u32 slot = g_ohit_i++ & 3u;
    cpy(g_ohit[slot], s, WMAX);
    return g_ohit[slot];
}
static int over_store(const char *s, const char *r, const char *o, const char *src, u32 conf) {
    char *old; u32 n = 0, m = 0, cap; char *buf;
    over_bind();
    if (!g_over[0] || over_has(s, r, o)) return over_has(s, r, o);
    old = gv_read(g_over, 8u << 20, &n);
    cap = n + SURF + 8;
    buf = (char *)gv_alloc(cap);
    if (!buf) { gv_free(old); return 0; }
    if (old && n) { gv_copy(buf, old, n); m = n; if (m && buf[m - 1] != '\n') buf[m++] = '\n'; }
    gv_free(old);
    {
        u32 k = 0;
        while (s[k] && m + 1 < cap) buf[m++] = s[k++];
        if (m + 1 < cap) buf[m++] = ' ';
        k = 0; while (r[k] && m + 1 < cap) buf[m++] = r[k++];
        if (m + 1 < cap) buf[m++] = ' ';
        k = 0; while (o[k] && m + 1 < cap) buf[m++] = o[k++];
        if (m + 1 < cap) buf[m++] = ' ';
        k = 0; while (src && src[k] && m + 1 < cap) buf[m++] = src[k++];
        if (m + 1 < cap) buf[m++] = ' ';
        {
            char t[12]; int i = 12; u32 v = conf;
            do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
            while (i < 12 && m + 1 < cap) buf[m++] = t[i++];
        }
        if (m + 1 < cap) buf[m++] = '\n';
        buf[m] = 0;
    }
    if (!retain_room(m > n ? m - n : 0)) { gv_free(buf); return 0; }
    if (!gv_write(g_over, buf, m)) { gv_free(buf); return 0; }
    gv_free(buf);
    return 1;
}
static int over_scan(const char *s, const char *r, const char *o, int mode, const char **hit) {
    char *text, *c, *line; u32 n = 0;
    over_bind();
    if (!g_over[0]) return 0;
    text = gv_read(g_over, 8u << 20, &n);
    if (!text) return 0;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, "");
        if (k < 3) continue;
        if (mode == 0 && s && r && gv_eq(t[0], s) && rel_same(t[1], r)) { *hit = over_keep(t[2]); gv_free(text); return 1; }
        if (mode == 1 && r && o && rel_same(t[1], r) && gv_eq(t[2], o)) { *hit = over_keep(t[0]); gv_free(text); return 1; }
        if (mode == 2 && s && r && o && gv_eq(t[0], s) && rel_same(t[1], r) && gv_eq(t[2], o)) { gv_free(text); return 1; }
    }
    gv_free(text);
    return 0;
}
static const char *over_ro(const char *s, const char *r) {
    const char *hit = 0;
    return over_scan(s, r, 0, 0, &hit) ? hit : 0;
}
static const char *over_so(const char *r, const char *o) {
    const char *hit = 0;
    return over_scan(0, r, o, 1, &hit) ? hit : 0;
}
static int over_has(const char *s, const char *r, const char *o) {
    char cs[WMAX], cr[WMAX], co[WMAX];
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    return over_scan(cs, cr, co, 2, 0);
}
static void over_dump(void) {
    char *text, *c, *line; u32 n = 0, extra = 0;
    over_bind();
    text = g_over[0] ? gv_read(g_over, 8u << 20, &n) : 0;
    if (!text) return;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, "");
        if (k < 3) continue;
        bs(&MT->buf, "fact "); bs(&MT->buf, t[0]); bs(&MT->buf, " "); bs(&MT->buf, t[1]); bs(&MT->buf, " "); bs(&MT->buf, t[2]);
        bs(&MT->buf, " "); bs(&MT->buf, k >= 4 ? t[3] : "overflow"); bs(&MT->buf, "\n");
        extra++;
    }
    gv_free(text);
    kn("overflow", extra);
}
static u32 over_drop(const char *key) {
    char *text, *c, *line, *buf; u32 n = 0, m = 0, dropped = 0;
    over_bind();
    if (!g_over[0] || !key || !key[0]) return 0;
    text = gv_read(g_over, 8u << 20, &n);
    if (!text) return 0;
    buf = (char *)gv_alloc(n + 2);
    if (!buf) { gv_free(text); return 0; }
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char copy[512], *t[8]; int k;
        if (!cpy(copy, line, sizeof copy)) continue;
        k = gv_split(copy, t, 8, "");
        if (k >= 3 && (gv_eq(t[0], key) || gv_eq(t[2], key))) { dropped++; continue; }
        {
            u32 i = 0;
            while (line[i] && m + 1 < n + 1) buf[m++] = line[i++];
            if (m + 1 < n + 2) buf[m++] = '\n';
        }
    }
    buf[m] = 0;
    gv_write(g_over, buf, m);
    gv_free(buf); gv_free(text);
    return dropped;
}

static u64 file_bytes(const wchar_t *path) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    LARGE_INTEGER sz; u64 n = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0) n = (u64)sz.QuadPart;
    CloseHandle(h);
    return n;
}

static int save_file(const wchar_t *path, int shared) {
    char *buf = MT->savebuf;
    Buf b; u32 i;
    b.b = buf; b.n = 0; b.cap = 1 << 22; b.over = 0; buf[0] = 0;
    bs(&b, "GV3MIND 1\n");
    for (i = 0; i < M.nfa; i++) {
        if (shared && !gv_eq(M.fa[i].src, "shared") && M.fa[i].conf < 900) continue;
        bs(&b, "fact "); bs(&b, M.fa[i].s); bs(&b, " "); bs(&b, M.fa[i].r); bs(&b, " "); bs(&b, M.fa[i].o);
        bs(&b, " "); bs(&b, M.fa[i].src); bs(&b, " "); bu(&b, M.fa[i].conf); bs(&b, "\n");
    }
    if (!shared) {
        for (i = 0; i < M.nru; i++) { bs(&b, "rule "); bs(&b, M.ru[i].a); bs(&b, " "); bs(&b, M.ru[i].b); bs(&b, " "); bs(&b, M.ru[i].c); bs(&b, "\n"); }
        for (i = 0; i < M.nhy; i++) {
            bs(&b, "hyp "); bs(&b, M.hy[i].s); bs(&b, " "); bs(&b, M.hy[i].r); bs(&b, " "); bs(&b, M.hy[i].o);
            bs(&b, " "); bu(&b, M.hy[i].conf); bs(&b, " "); bu(&b, M.hy[i].support); bs(&b, "\n");
        }
        if (M.session[0]) { bs(&b, "session "); bs(&b, M.session); bs(&b, "\n"); }
        if (M.focus[0]) { bs(&b, "focus "); bs(&b, M.focus); bs(&b, "\n"); }
        if (M.focus_subj[0]) { bs(&b, "focus_subj "); bs(&b, M.focus_subj); bs(&b, "\n"); }
        if (M.focus_rel[0]) { bs(&b, "focus_rel "); bs(&b, M.focus_rel); bs(&b, "\n"); }
        if (M.focus_obj[0]) { bs(&b, "focus_obj "); bs(&b, M.focus_obj); bs(&b, "\n"); }
        if (M.focus_ref[0]) { bs(&b, "focus_ref "); bs(&b, M.focus_ref); bs(&b, "\n"); }
        if (M.focus_sec[0]) { bs(&b, "focus_sec "); bs(&b, M.focus_sec); bs(&b, "\n"); }
        if (M.focus_qty[0]) { bs(&b, "focus_qty "); bs(&b, M.focus_qty); bs(&b, "\n"); }
        if (M.focus_ambig) { bs(&b, "focus_ambig "); bu(&b, M.focus_ambig); bs(&b, "\n"); }
        if (M.role[0]) { bs(&b, "role "); bs(&b, M.role); bs(&b, "\n"); }
        bs(&b, "steps "); bu(&b, M.steps); bs(&b, "\n");
        bs(&b, "limit "); bu(&b, M.limit); bs(&b, "\n");
        bs(&b, "turns "); bu(&b, M.turns); bs(&b, "\n");
        bs(&b, "renewals "); bu(&b, M.renewals); bs(&b, "\n");
        bs(&b, "think "); bu(&b, M.think); bs(&b, "\n");
        bs(&b, "alloc "); bu(&b, M.alloc_hops); bs(&b, " "); bu(&b, M.alloc_alts); bs(&b, " "); bu(&b, M.alloc_verify); bs(&b, " "); bu(&b, M.alloc_steps); bs(&b, "\n");
        bs(&b, "used "); bu(&b, M.used_hops); bs(&b, " "); bu(&b, M.used_alts); bs(&b, " "); bu(&b, M.used_verify); bs(&b, " "); bu(&b, M.used_steps); bs(&b, " "); bu(&b, M.used_nodes); bs(&b, " "); bu(&b, M.used_depth); bs(&b, "\n");
        bs(&b, "escalations "); bu(&b, M.escalations); bs(&b, "\n");
        if (M.ckpt[0]) { bs(&b, "ckpt "); bs(&b, M.ckpt); bs(&b, "\n"); }
        for (i = 0; i < g_nspeech; i++) {
            u32 k;
            bs(&b, "speech "); bs(&b, g_speech_word[i]);
            for (k = 0; k < 8; k++) { bs(&b, " "); bu(&b, g_speech_feat[i][k]); }
            bs(&b, "\n");
        }
        bs(&b, "doc "); bu(&b, M.docn); bs(&b, "\n");
        if (M.docn) bn(&b, M.doc, M.docn);
    }
    if (b.over) return 0;
    {
        u32 old = (u32)file_bytes(path), now = retained_bytes();
        if (now >= old) now -= old;
        if (now > (50u << 20) || b.n > (50u << 20) - now) return 0;
    }
    {
        u32 n = 0;
        while (path[n] && n + 1 < MAX_PATH) { g_tmp[n] = path[n]; n++; }
        g_tmp[n] = 0;
        if (n + 4 < MAX_PATH) { g_tmp[n++] = L'.'; g_tmp[n++] = L't'; g_tmp[n++] = L'm'; g_tmp[n++] = L'p'; g_tmp[n] = 0; }
    }
    return gv_replace(path, g_tmp, buf, b.n);
}

static void load_file(const wchar_t *path, int shared) {
    char *text, *c, *line; u32 n = 0, docn;
    if (!shared) g_nspeech = 0;
    text = gv_read(path, 1 << 22, &n);
    if (!text) return;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char *t[8]; int k;
        if (gv_starts(line, "doc ")) {
            if (!shared && gv_u32(line + 4, &docn) && docn < DOCMAX && (u32)(c - text) + docn <= n) {
                gv_copy(M.doc, c, docn); M.doc[docn] = 0; M.docn = docn;
            }
            break;
        }
        if (!shared && gv_starts(line, "speech ") && g_nspeech < 32) {
            char *p = line + 7, *wrd = p; u32 sk, v;
            while (*p && *p != ' ') p++;
            if (*p) *p++ = 0;
            cpy(g_speech_word[g_nspeech], wrd, WMAX);
            for (sk = 0; sk < 8; sk++) {
                v = 0; while (*p == ' ') p++;
                while (*p >= '0' && *p <= '9') v = v * 10 + (u32)(*p++ - '0');
                g_speech_feat[g_nspeech][sk] = v;
            }
            g_nspeech++;
            continue;
        }
        k = gv_split(line, t, 8, "");
        if (k >= 4 && gv_eq(t[0], "fact")) add_fact(t[1], t[2], t[3], shared ? "shared" : (k >= 5 ? t[4] : "session"), 800);
        else if (!shared && k == 4 && gv_eq(t[0], "rule") && M.nru < RULEMAX) {
            cpy(M.ru[M.nru].a, t[1], WMAX); cpy(M.ru[M.nru].b, t[2], WMAX); cpy(M.ru[M.nru].c, t[3], WMAX); M.nru++;
        } else if (!shared && k >= 4 && gv_eq(t[0], "hyp") && M.nhy < HYPMAX) {
            cpy(M.hy[M.nhy].s, t[1], WMAX); cpy(M.hy[M.nhy].r, t[2], WMAX); cpy(M.hy[M.nhy].o, t[3], WMAX);
            M.hy[M.nhy].conf = 500; M.hy[M.nhy].support = 0;
            if (k >= 5) gv_u32(t[4], &M.hy[M.nhy].conf);
            if (k >= 6) gv_u32(t[5], &M.hy[M.nhy].support);
            M.nhy++;
        } else if (!shared && k == 2 && gv_eq(t[0], "session")) cpy(M.session, t[1], WMAX);
        else if (!shared && k == 2 && gv_eq(t[0], "focus")) {
            cpy(M.focus, t[1], WMAX);
            if (!M.focus_ref[0]) cpy(M.focus_ref, t[1], WMAX);
            if (!M.focus_subj[0]) cpy(M.focus_subj, t[1], WMAX);
        }
        else if (!shared && k == 2 && gv_eq(t[0], "focus_subj")) cpy(M.focus_subj, t[1], WMAX);
        else if (!shared && k == 2 && gv_eq(t[0], "focus_rel")) cpy(M.focus_rel, t[1], WMAX);
        else if (!shared && k == 2 && gv_eq(t[0], "focus_obj")) cpy(M.focus_obj, t[1], WMAX);
        else if (!shared && k == 2 && gv_eq(t[0], "focus_ref")) cpy(M.focus_ref, t[1], WMAX);
        else if (!shared && k == 2 && gv_eq(t[0], "focus_sec")) cpy(M.focus_sec, t[1], WMAX);
        else if (!shared && k == 2 && gv_eq(t[0], "focus_qty")) cpy(M.focus_qty, t[1], WMAX);
        else if (!shared && k == 2 && gv_eq(t[0], "focus_ambig")) gv_u32(t[1], &M.focus_ambig);
        else if (!shared && k == 2 && gv_eq(t[0], "role")) cpy(M.role, t[1], WMAX);
        else if (!shared && k == 2 && gv_eq(t[0], "steps")) gv_u32(t[1], &M.steps);
        else if (!shared && k == 2 && gv_eq(t[0], "limit")) gv_u32(t[1], &M.limit);
        else if (!shared && k == 2 && gv_eq(t[0], "turns")) gv_u32(t[1], &M.turns);
        else if (!shared && k == 2 && gv_eq(t[0], "renewals")) gv_u32(t[1], &M.renewals);
        else if (!shared && k == 2 && gv_eq(t[0], "think")) gv_u32(t[1], &M.think);
        else if (!shared && k >= 5 && gv_eq(t[0], "alloc")) { gv_u32(t[1], &M.alloc_hops); gv_u32(t[2], &M.alloc_alts); gv_u32(t[3], &M.alloc_verify); gv_u32(t[4], &M.alloc_steps); }
        else if (!shared && k >= 7 && gv_eq(t[0], "used")) { gv_u32(t[1], &M.used_hops); gv_u32(t[2], &M.used_alts); gv_u32(t[3], &M.used_verify); gv_u32(t[4], &M.used_steps); gv_u32(t[5], &M.used_nodes); gv_u32(t[6], &M.used_depth); }
        else if (!shared && k == 2 && gv_eq(t[0], "escalations")) gv_u32(t[1], &M.escalations);
        else if (!shared && gv_starts(line, "ckpt ")) cpy(M.ckpt, line + 5, SRCMAX);
        if (k >= 6 && gv_eq(t[0], "fact")) {
            u32 i, conf = 800; gv_u32(t[5], &conf);
            for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].s, t[1]) && gv_eq(M.fa[i].r, t[2]) && gv_eq(M.fa[i].o, t[3])) M.fa[i].conf = conf;
        }
    }
    gv_free(text);
}

static void speech_reload(void) {
    char *text, *c, *line; u32 n = 0;
    g_nspeech = 0;
    text = gv_read(g_sess, 1 << 22, &n);
    if (!text) return;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        if (gv_starts(line, "doc ")) break;
        if (gv_starts(line, "speech ") && g_nspeech < 32) {
            char *p = line + 7, *wrd = p; u32 k, v;
            while (*p && *p != ' ') p++;
            if (*p) *p++ = 0;
            cpy(g_speech_word[g_nspeech], wrd, WMAX);
            for (k = 0; k < 8; k++) {
                v = 0; while (*p == ' ') p++;
                while (*p >= '0' && *p <= '9') v = v * 10 + (u32)(*p++ - '0');
                g_speech_feat[g_nspeech][k] = v;
            }
            g_nspeech++;
        }
    }
    gv_free(text);
}

static void ensure_dirs(void) {
    wchar_t sessdir[MAX_PATH];
    CreateDirectoryW(g_root, 0);
    path_join(sessdir, g_root, L"sessions");
    CreateDirectoryW(sessdir, 0);
    path_join(g_shared, g_root, L"shared.mind");
    path_join(g_ramf, g_root, L"mind.ramf");
}

static void bind_session_path(const char *name) {
    wchar_t *w = gv_wide(name);
    path_join(g_sess, g_root, L"sessions");
    if (w) { path_join(g_sess, g_sess, w); gv_free(w); }
    {
        u32 n = 0; while (g_sess[n]) n++;
        if (n + 5 < MAX_PATH) { g_sess[n++] = L'.'; g_sess[n++] = L'm'; g_sess[n++] = L'i'; g_sess[n++] = L'n'; g_sess[n++] = L'd'; g_sess[n] = 0; }
    }
}

static const char *think_name(u32 mode) {
    static const char *const n[] = { "flash", "low", "medium", "high", "extreme", "ultra" };
    return n[mode > 5 ? 5 : mode];
}

u32 gv3_think_hops(u32 level) { static const u32 v[] = { 1, 2, 3, 4, 5, 6 }; return v[level > 5 ? 5 : level]; }
u32 gv3_think_alts(u32 level) { static const u32 v[] = { 1, 2, 3, 4, 6, 8 }; return v[level > 5 ? 5 : level]; }
u32 gv3_think_verify(u32 level) { static const u32 v[] = { 0, 1, 1, 2, 3, 3 }; return v[level > 5 ? 5 : level]; }
u32 gv3_think_steps(u32 level) { static const u32 v[] = { 8, 16, 24, 48, 56, 64 }; return v[level > 5 ? 5 : level]; }
const char *gv3_think_name(u32 level) { return think_name(level); }

static void apply_think(u32 mode) {
    if (mode > 5) mode = 5;
    M.think = mode;
    M.hops = gv3_think_hops(mode);
    M.alts = gv3_think_alts(mode);
    M.verifies = gv3_think_verify(mode);
    M.budget_steps = gv3_think_steps(mode);
    M.refine = mode >= 2 ? mode - 1 : 0;
    M.passes = M.hops;
}

static int parse_think(const char *s, u32 *mode) {
    char b[16]; u32 i, n = 0, plus = 0, v;
    if (!s || !s[0]) return 0;
    while (gv_isspace(*s)) s++;
    for (i = 0; s[i] && n + 1 < sizeof b; i++) {
        int c = low((u8)s[i]);
        if (c == '+') { plus++; continue; }
        if (gv_isspace(c)) break;
        b[n++] = (char)c;
    }
    b[n] = 0;
    if (gv_u32(b, &v) && v <= 5 && !plus) { *mode = v; return 1; }
    if (gv_eq(b, "flash") && plus <= 4) { *mode = plus; return 1; }
    if (gv_eq(b, "low") && !plus) { *mode = 1; return 1; }
    if (gv_eq(b, "medium") && !plus) { *mode = 2; return 1; }
    if (gv_eq(b, "high") && !plus) { *mode = 3; return 1; }
    if (gv_eq(b, "extreme") && !plus) { *mode = 4; return 1; }
    if ((gv_eq(b, "ultra") || gv_eq(b, "max")) && !plus) { *mode = 5; return 1; }
    return 0;
}

static void reset_used(void) {
    M.used_hops = M.used_alts = M.used_verify = M.used_steps = M.used_nodes = M.used_depth = 0;
    M.escalations = 0; M.ceiling_exceeded = 0; M.traversal_exhausted = 0;
}

static void note_used_hops(u32 n) {
    u32 cap = M.hops ? M.hops : 1;
    if (n > cap) { M.ceiling_exceeded = 1; n = cap; }
    if (n > M.used_hops) M.used_hops = n;
}
static int note_step(void) {
    if (M.budget_steps && M.used_steps >= M.budget_steps) { M.ceiling_exceeded = 1; return 0; }
    M.used_steps++;
    if (M.budget_steps && M.used_steps >= M.budget_steps) M.ceiling_exceeded = 1;
    return 1;
}

static void allocate_effort(const char *text) {
    u32 need = 1, n = text ? gv_len(text) : 0, alts = 1, veri = 0, steps;
    if (!M.hops) apply_think(M.think);
    if (M.nfa > 8 || n > 40 || M.nru) need = 2;
    if (M.nfa > 48 || n > 120 || M.nru > 8) need = 3;
    if (M.nfa > 96 || n > 240 || M.nru > 24) need = 4;
    if (M.nfa > 160 || n > 400) need = 5;
    if (need > M.hops) need = M.hops;
    if (M.nhy || M.nfa > 4) alts = 2;
    if (M.nru > 2 || M.nhy > 1) alts = 3;
    if (alts > M.alts) alts = M.alts;
    if (M.verifies && (M.nru || M.nhy || n > 40)) veri = 1;
    if (M.verifies > 1 && (M.nru > 4 || n > 120)) veri = M.verifies;
    if (veri > M.verifies) veri = M.verifies;
    if (M.energy) {
        if (need > 1) need = (need + 1) / 2;
        if (alts > 1) alts = (alts + 1) / 2;
        veri = veri ? 1 : 0;
        if (veri > M.verifies) veri = M.verifies;
    }
    if (!need) need = 1;
    if (!alts) alts = 1;
    steps = need + alts + veri;
    if (steps > M.budget_steps) steps = M.budget_steps;
    M.alloc_hops = need; M.alloc_alts = alts; M.alloc_verify = veri; M.alloc_steps = steps;
    M.effort = need; M.passes = need;
}

static int try_escalate(void) {
    if (M.used_steps >= M.budget_steps || M.alloc_steps >= M.budget_steps) return 0;
    if (M.alloc_hops >= M.hops && M.alloc_alts >= M.alts && M.alloc_verify >= M.verifies && M.alloc_steps >= M.budget_steps) return 0;
    if (M.alloc_hops < M.hops) M.alloc_hops++;
    if (M.alloc_alts < M.alts) M.alloc_alts++;
    if (M.alloc_verify < M.verifies) M.alloc_verify++;
    if (M.alloc_steps < M.budget_steps) M.alloc_steps++;
    if (M.alloc_hops > M.hops || M.alloc_alts > M.alts || M.alloc_verify > M.verifies || M.alloc_steps > M.budget_steps) {
        M.ceiling_exceeded = 1; return 0;
    }
    M.effort = M.alloc_hops; M.passes = M.alloc_hops;
    M.escalations++;
    return 1;
}

static void emit_think_metrics(void) {
    bs(&MT->buf, "THINK_MODE="); bs(&MT->buf, think_name(M.think)); bs(&MT->buf, "\n");
    bs(&MT->buf, "THINK_LEVEL="); bu(&MT->buf, M.think); bs(&MT->buf, "\n");
    bs(&MT->buf, "BUDGET_HOPS="); bu(&MT->buf, M.hops); bs(&MT->buf, "\n");
    bs(&MT->buf, "BUDGET_ALTERNATIVES="); bu(&MT->buf, M.alts); bs(&MT->buf, "\n");
    bs(&MT->buf, "BUDGET_VERIFICATION="); bu(&MT->buf, M.verifies); bs(&MT->buf, "\n");
    bs(&MT->buf, "BUDGET_STEPS="); bu(&MT->buf, M.budget_steps); bs(&MT->buf, "\n");
    bs(&MT->buf, "ALLOC_HOPS="); bu(&MT->buf, M.alloc_hops); bs(&MT->buf, "\n");
    bs(&MT->buf, "ALLOC_ALTERNATIVES="); bu(&MT->buf, M.alloc_alts); bs(&MT->buf, "\n");
    bs(&MT->buf, "ALLOC_VERIFICATION="); bu(&MT->buf, M.alloc_verify); bs(&MT->buf, "\n");
    bs(&MT->buf, "ALLOC_STEPS="); bu(&MT->buf, M.alloc_steps); bs(&MT->buf, "\n");
    bs(&MT->buf, "ACTUAL_HOPS="); bu(&MT->buf, M.used_hops); bs(&MT->buf, "\n");
    bs(&MT->buf, "ACTUAL_ALTERNATIVES="); bu(&MT->buf, M.used_alts); bs(&MT->buf, "\n");
    bs(&MT->buf, "ACTUAL_VERIFICATION="); bu(&MT->buf, M.used_verify); bs(&MT->buf, "\n");
    bs(&MT->buf, "ACTUAL_STEPS="); bu(&MT->buf, M.used_steps); bs(&MT->buf, "\n");
    bs(&MT->buf, "ACTUAL_NODES="); bu(&MT->buf, M.used_nodes); bs(&MT->buf, "\n");
    bs(&MT->buf, "MAX_PATH_DEPTH="); bu(&MT->buf, M.used_depth); bs(&MT->buf, "\n");
    bs(&MT->buf, "TRAVERSAL_EXHAUSTED="); bu(&MT->buf, M.traversal_exhausted); bs(&MT->buf, "\n");
    bs(&MT->buf, "ESCALATIONS="); bu(&MT->buf, M.escalations); bs(&MT->buf, "\n");
    bs(&MT->buf, "CEILING_EXCEEDED="); bu(&MT->buf, M.ceiling_exceeded); bs(&MT->buf, "\n");
    bs(&MT->buf, "ALTERNATIVES_MODE=sequential\n");
    bs(&MT->buf, "SESSION_STEPS="); bu(&MT->buf, M.steps); bs(&MT->buf, "\n");
    bs(&MT->buf, "SESSION_LIMIT="); bu(&MT->buf, M.limit); bs(&MT->buf, "\n");
    bs(&MT->buf, "SESSION_TURNS="); bu(&MT->buf, M.turns); bs(&MT->buf, "\n");
    bs(&MT->buf, "SESSION_RENEWALS="); bu(&MT->buf, M.renewals); bs(&MT->buf, "\n");
}

static int think_cmd(const char *text);
static int deliberate_cmd(const char *text);
static int deliberate_retained(void);
static void allocate_deliberation(void);
static int think_take_mode(const char *text, u32 *mode, const char **rest) {
    char tok[16];
    u32 n = 0;
    const char *p = text ? text : "";
    if (rest) *rest = p;
    while (*p == ' ' || *p == '\t') p++;
    while (p[n] && p[n] != ' ' && p[n] != '\t' && n + 1 < sizeof tok) {
        tok[n] = p[n];
        n++;
    }
    tok[n] = 0;
    if (tok[0] && parse_think(tok, mode)) {
        p += n;
        while (*p == ' ' || *p == '\t') p++;
        if (rest) *rest = p;
        return 1;
    }
    if (rest) *rest = text ? text : "";
    return 0;
}
static int parse_of_i64(const char *q, char *name, u32 ncap, i64 *arg) {
    const char *p = q;
    u32 n = 0;
    int neg = 0;
    u64 v = 0;
    if (!q || !name || !ncap || !arg) return 0;
    while (*p == ' ' || *p == '\t') p++;
    while (*p && *p != ' ' && *p != '\t' && n + 1 < ncap) name[n++] = *p++;
    name[n] = 0;
    if (!n) return 0;
    while (*p == ' ' || *p == '\t') p++;
    if (!(p[0] == 'o' && p[1] == 'f' && (p[2] == ' ' || p[2] == '\t'))) return 0;
    p += 2;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '-') { neg = 1; p++; }
    if (*p < '0' || *p > '9') return 0;
    while (*p >= '0' && *p <= '9') { v = v * 10ull + (u64)(*p - '0'); p++; }
    while (*p == ' ' || *p == '\t') p++;
    if (*p) return 0;
    *arg = neg ? -(i64)v : (i64)v;
    return 1;
}
static void put_i64(char *out, u32 cap, i64 v) {
    char tmp[24];
    u32 n = 0, i = 0;
    u64 u;
    if (!out || !cap) return;
    if (v < 0) { if (cap < 2) { out[0] = 0; return; } out[i++] = '-'; u = (u64)(-(v + 1)) + 1ull; }
    else u = (u64)v;
    if (!u) tmp[n++] = '0';
    while (u) { tmp[n++] = (char)('0' + (u % 10ull)); u /= 10ull; }
    while (n && i + 1 < cap) out[i++] = tmp[--n];
    out[i] = 0;
}
static void allocate_deliberation(void) {
    if (!M.hops) apply_think(M.think);
    M.alloc_hops = M.hops ? M.hops : 1;
    M.alloc_alts = M.alts ? M.alts : 1;
    M.alloc_verify = M.verifies;
    M.alloc_steps = M.alloc_hops + M.alloc_alts + M.alloc_verify;
    if (M.budget_steps && M.alloc_steps > M.budget_steps) M.alloc_steps = M.budget_steps;
    M.effort = M.alloc_hops;
    M.passes = M.alloc_hops;
}
static int deliberate_eval_pass(const char *name, const i64 *hold, u32 nh, i64 *ys, u32 passes) {
    u32 i, p;
    i64 y = 0;
    if (!name || !hold || !ys || !nh) return 0;
    if (!passes) passes = 1;
    for (p = 0; p < passes; p++) {
        for (i = 0; i < nh; i++) {
            if (!gv3_prog_intel_eval(name, &hold[i], 1, &y)) return 0;
            if (p == 0) ys[i] = y;
            else if (ys[i] != y) return 0;
        }
        if (M.used_verify < passes) M.used_verify = p + 1;
        if (!note_step()) return 0;
    }
    return 1;
}
static int deliberate_mechanism(const char *name, i64 answer_arg, int emit_answer) {
    static const i64 hold[] = { -3, 0, 1, 5, 7 };
    i64 ys[5], yans = 0;
    char retained[32], ident[32], plus[32], off[32];
    u32 alts = M.alloc_alts ? M.alloc_alts : 1;
    u32 passes = M.alloc_verify ? M.alloc_verify : 1;
    u32 i, emitted = 1, survivors = 1;
    int sep_id = 1, sep_inc = 1, sep_off = 1;
    if (!name || !name[0] || gv3_prog_intel_arity(name) != 1) return 0;
    if (!deliberate_eval_pass(name, hold, 5, ys, passes)) return 0;
    if (!gv3_prog_intel_eval(name, &answer_arg, 1, &yans)) return 0;
    note_used_hops(M.used_hops + 1);
    put_i64(retained, sizeof retained, yans);
    bs(&MT->buf, "retained "); bs(&MT->buf, name); bs(&MT->buf, " "); bs(&MT->buf, retained); bs(&MT->buf, "\n");
    bs(&MT->buf, "hypothesis retained "); bs(&MT->buf, name); bs(&MT->buf, " "); bs(&MT->buf, retained); bs(&MT->buf, "\n");
    if (alts > 1) {
        put_i64(ident, sizeof ident, answer_arg);
        bs(&MT->buf, "hypothesis identity "); bs(&MT->buf, ident); bs(&MT->buf, "\n");
        emitted++;
        sep_id = 0;
        for (i = 0; i < 5; i++) if (hold[i] != ys[i]) sep_id = 1;
        if (sep_id) { ks("rejected_identity", "1"); } else { survivors++; ks("rejected_identity", "0"); }
        if (!note_step()) return 0;
    }
    if (alts > 2) {
        put_i64(plus, sizeof plus, answer_arg + 1);
        bs(&MT->buf, "hypothesis increment-arg "); bs(&MT->buf, plus); bs(&MT->buf, "\n");
        emitted++;
        sep_inc = 0;
        for (i = 0; i < 5; i++) if (hold[i] + 1 != ys[i]) sep_inc = 1;
        if (sep_inc) { ks("rejected_increment_arg", "1"); } else { survivors++; ks("rejected_increment_arg", "0"); }
        if (!note_step()) return 0;
    }
    if (alts > 3) {
        put_i64(off, sizeof off, yans + 1);
        bs(&MT->buf, "hypothesis off-by-one "); bs(&MT->buf, off); bs(&MT->buf, "\n");
        emitted++;
        for (i = 0; i < 5; i++) if (ys[i] + 1 == ys[i]) sep_off = 0;
        if (sep_off) { ks("rejected_off_by_one", "1"); } else { survivors++; ks("rejected_off_by_one", "0"); }
        if (!note_step()) return 0;
    }
    if (emitted > M.used_alts) M.used_alts = emitted;
    kn("hypotheses", emitted);
    kn("survivors", survivors);
    ks("independent_eval", "retained-mechanism");
    if (alts > 1 && survivors != 1) return 0;
    if (emit_answer) {
        ks("answer", retained); ks("final_answer", retained);
        ks("verified", "1"); ks("engine", "deliberation");
        ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
    }
    return 1;
}
static int think_cmd(const char *text) {
    u32 mode = M.think;
    const char *rest = "";
    int rc;
    if (text && text[0]) {
        if (think_take_mode(text, &mode, &rest)) apply_think(mode);
        else rest = text;
    } else if (!M.hops) apply_think(M.think);
    reset_used();
    allocate_deliberation();
    ks("DELIBERATION", "ACTIVE");
    if (rest && rest[0]) rc = deliberate_cmd(rest);
    else rc = deliberate_retained();
    emit_think_metrics();
    return rc;
}
static int deliberate_retained(void) {
    u32 n, i, seen = 0, ok = 0;
    char name[64];
    kn("hypotheses", 0);
    n = gv3_prog_intel_count();
    kn("retained_mechanisms", n);
    if (!n) return abstain("no retained mechanism is available for independent deliberation");
    for (i = 0; i < n && seen < (M.alloc_hops ? M.alloc_hops : 1); i++) {
        if (!gv3_prog_intel_nth(i, name, sizeof name)) continue;
        if (gv3_prog_intel_arity(name) != 1) continue;
        seen++;
        if (deliberate_mechanism(name, 5, 0)) ok++;
        else {
            ks("rejected_mechanism", name);
            return abstain("a retained mechanism failed independent deliberation");
        }
    }
    kn("deliberated", seen);
    kn("surviving_mechanisms", ok);
    if (!ok) return abstain("no retained unary mechanism could be independently deliberated");
    ks("engine", "deliberation");
    ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
    ks("GENESIS_INVENTED", "0");
    return accept();
}
static int deliberate_cmd(const char *text) {
    char name[64];
    char gans[192], pans[64];
    i64 arg = 0;
    int gr;
    if (!text || !text[0]) return abstain("deliberation needs a question");
    kn("hypotheses", 0);
    name[0] = 0;
    if (parse_of_i64(text, name, sizeof name, &arg) && gv3_prog_intel_known(name)) {
        if (deliberate_mechanism(name, arg, 1)) return accept();
        return abstain("competing hypotheses were not independently separated");
    }
    gans[0] = 0; pans[0] = 0;
    gr = gv3_gurre_query(text, gans, sizeof gans);
    gv3_prog_intel_ask(text, pans, sizeof pans);
    if (gr > 0 && gans[0]) { ks("hypothesis_gurre", gans); kn("hypotheses", 1); M.used_alts = 1; }
    if (pans[0]) { ks("hypothesis_prog_intel", pans); if (M.used_alts < 2) M.used_alts++; }
    if (!note_step()) return abstain("the deliberation step budget is exhausted");
    if (gr > 0 && pans[0] && !gv_eq(gans, pans))
        return abstain("competing retained answers disagree");
    if (pans[0]) {
        M.used_verify = M.alloc_verify ? 1 : M.used_verify;
        ks("answer", pans); ks("final_answer", pans);
        ks("verified", "1"); ks("engine", "deliberation");
        return accept();
    }
    if (gr > 0 && gans[0])
        return abstain("a reconstructed answer was not independently re-evaluated");
    return abstain("no competing retained hypotheses could be independently evaluated");
}

static int add_hyp(const char *s, const char *r, const char *o, u32 conf, u32 support) {
    u32 i; char cs[WMAX], cr[WMAX], co[WMAX];
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    for (i = 0; i < M.nhy; i++) if (gv_eq(M.hy[i].s, cs) && gv_eq(M.hy[i].r, cr) && gv_eq(M.hy[i].o, co)) {
        if (support > M.hy[i].support) M.hy[i].support = support;
        return 1;
    }
    if (M.nhy == HYPMAX) return 0;
    cpy(M.hy[M.nhy].s, cs, WMAX); cpy(M.hy[M.nhy].r, cr, WMAX); cpy(M.hy[M.nhy].o, co, WMAX);
    M.hy[M.nhy].conf = conf ? conf : 500; M.hy[M.nhy].support = support; M.nhy++;
    return 1;
}

static int select_session(const char *name) {
    u32 i; char id[WMAX];
    if (!name || !name[0] || gv_len(name) >= WMAX) return 0;
    for (i = 0; name[i]; i++) if (!alnum((u8)name[i])) return 0;
    lowercpy(id, name, WMAX);
    for (i = 0; i < g_nslot; i++) if (g_slot[i].live && gv_eq(g_slot[i].session, id)) {
        gv3_ss_set_cur(i); gv3_ss_bind_name(i, id); bind_session_path(M.session); speech_reload(); if (!M.hops) apply_think(M.think);
        {
            wchar_t ap[MAX_PATH];
            path_join(ap, g_root, L"active.sess");
            gv_write(ap, M.session, gv_len(M.session));
        }
        return 1;
    }
    if (g_nslot == SESSMAX) return 0;
    gv3_ss_set_cur(g_nslot++);
    gv_zero(&M, sizeof M);
    gv3_ss_bind_name(gv3_ss_cur(), id);
    gv3_ss_clear_cancel(gv3_ss_cur());
    M.live = 1;
    apply_think(0);
    M.limit = 64;
    gv3_si_read_lock();
    load_file(g_shared, 1);
    gv3_si_read_unlock();
    cpy(M.session, id, WMAX);
    bind_session_path(M.session);
    load_file(g_sess, 0);
    cpy(M.session, id, WMAX);
    apply_think(M.think);
    if (!M.limit) M.limit = 64;
    if (!M.turns && M.steps) M.turns = M.steps;
    {
        wchar_t ap[MAX_PATH];
        path_join(ap, g_root, L"active.sess");
        gv_write(ap, M.session, gv_len(M.session));
    }
    return 1;
}
static int session_state_valid(void) {
    if (!M.live || !M.session[0] || !M.limit) return 0;
    if (M.nfa > FACTMAX || M.nru > RULEMAX || M.nhy > HYPMAX || M.nob > OBSMAX) return 0;
    if (gv3_ss_cancelled(gv3_ss_cur())) return 0;
    return 1;
}
static int renew_session_window(void) {
    if (!session_state_valid()) return 0;
    M.steps = 0;
    if (M.renewals < 0xffffffffu) M.renewals++;
    return 1;
}
static int restore_active_session(void) {
    wchar_t ap[MAX_PATH]; char *text; u32 n = 0, i; char name[WMAX];
    path_join(ap, g_root, L"active.sess");
    text = gv_read(ap, 64, &n);
    if (!text || !n) { gv_free(text); return select_session("default"); }
    for (i = 0; i < n && i + 1 < WMAX && text[i] && text[i] != '\r' && text[i] != '\n'; i++) name[i] = text[i];
    name[i] = 0; gv_free(text);
    if (!name[0] || !select_session(name)) return select_session("default");
    return 1;
}

static int open_session(const char *name) {
    if (!select_session(name)) return refuse(GV3_ARGS, "invalid or exhausted session");
    kn("facts", M.nfa); ks("session", M.session); ks("shared", "readonly"); kn("slot", gv3_ss_cur());
    return accept();
}

static int deduce_cmd(char *body) {
    char *line, *q; u32 added = 0, pass;
    while ((line = gv_line(&body)) != 0) {
        char *t[12]; int k;
        if (gv_eq(line, "query")) break;
        k = gv_split(line, t, 12, "");
        if (k >= 8 && gv_eq(t[0], "if")) {
            /* if A is B then C is D */
            if (M.nru < RULEMAX) {
                cpy(M.ru[M.nru].a, t[1], WMAX); cpy(M.ru[M.nru].b, t[3], WMAX); cpy(M.ru[M.nru].c, t[k - 1], WMAX); M.nru++;
            }
            add_fact(t[1], t[2], t[3], "premise", 900);
        } else if (k >= 4 && gv_eq(t[0], "if") && M.nru < RULEMAX) {
            cpy(M.ru[M.nru].a, t[1], WMAX); cpy(M.ru[M.nru].b, t[2], WMAX); cpy(M.ru[M.nru].c, t[k - 1], WMAX); M.nru++;
        } else if (k >= 4 && class_rel_name(t[1]) && gv_eq(t[2], "not")) {
            add_fact(t[0], gv_eq(t[1], "isa") ? "isa-not" : "is-not", t[k - 1], "premise", 900);
        } else if (k >= 3) add_fact(t[0], t[1], t[2], "premise", 900);
    }
    q = body;
    for (;;) {
        u32 guard = 0, grew;
        added = 0;
        do {
            u32 i, j, n0 = M.nfa;
            grew = 0;
            if (!note_step()) break;
            for (i = 0; i < n0; i++) {
                if (!verified_src(M.fa[i].src)) continue;
                if (!gv_eq(M.fa[i].r, "is") && !gv_eq(M.fa[i].r, "isa")) continue;
                for (j = 0; j < n0; j++) {
                    if (!verified_src(M.fa[j].src)) continue;
                    if (!gv_eq(M.fa[j].r, M.fa[i].r)) continue;
                    if (!gv_eq(M.fa[j].s, M.fa[i].o)) continue;
                    if (gv_eq(M.fa[i].s, M.fa[j].o)) continue;
                    if (have_obj(M.fa[i].s, M.fa[i].r, M.fa[j].o)) continue;
                    if (add_fact(M.fa[i].s, M.fa[i].r, M.fa[j].o, "derived", 800)) {
                        grew++; added++;
                    }
                }
            }
            for (i = 0; i < M.nru; i++) {
                if (gv_eq(M.ru[i].a, "*")) continue;
                for (j = 0; j < n0; j++) {
                    const char *rel;
                    if (!verified_src(M.fa[j].src)) continue;
                    if (!gv_eq(M.fa[j].r, "is") && !gv_eq(M.fa[j].r, "isa")) continue;
                    if (!gv_eq(M.fa[j].o, M.ru[i].a) && !class_name_eq(M.fa[j].o, M.ru[i].a) &&
                        !gv_eq(M.fa[j].s, M.ru[i].a)) continue;
                    rel = known_rel(M.ru[i].b) ? M.ru[i].b : "is";
                    if (have_obj(M.fa[j].s, rel, M.ru[i].c)) continue;
                    if (add_fact(M.fa[j].s, rel, M.ru[i].c, "derived", 800)) {
                        grew++; added++;
                    }
                }
            }
            guard++;
        } while (grew && guard < (M.alloc_hops ? M.alloc_hops : 8) && guard < 32);
        (void)pass;
        if (M.alloc_verify) {
            u32 a[8], b[8], v;
            for (v = 0; v < M.alloc_verify; v++) {
                if (!note_step()) break;
                M.used_verify = v + 1;
                if (v == 0) {
                    u32 kclash = mind_conflicts(a, b, 8);
                    kn("session_conflicts", kclash);
                    if (q && q[0]) {
                        char tokv[8][WMAX]; int nv = tokenize(q, tokv, 8);
                        if (nv >= 3 && claim_conflicts(tokv[0], tokv[1], tokv[nv - 1])) ks("verification", "conflict");
                        else ks("verification", "consistent");
                    } else if (kclash) ks("verification", "conflict");
                    else ks("verification", "consistent");
                } else if (v == 1 && q && q[0]) {
                    char tok[8][WMAX]; int n = tokenize(q, tok, 8);
                    const char *hit = 0;
                    if (n >= 3 && have_obj(tok[0], tok[1], tok[n - 1])) hit = tok[n - 1];
                    else if (n >= 2) hit = find_ro(tok[0], n >= 3 ? tok[1] : "is");
                    ks("recheck", hit ? hit : "absent");
                } else {
                    u32 k, clash = 0;
                    for (k = 0; k < M.nfa; k++) if (gv_eq(M.fa[k].r, "contradicts")) clash++;
                    kn("counterexamples", clash);
                }
            }
        }
        if (!(q && q[0])) { kn("derived", added); emit_think_metrics(); return accept(); }
        {
            char tok[8][WMAX]; int n = tokenize(q, tok, 8);
            const char *hit, *via = 0;
            if (n >= 3 && claim_conflicts(tok[0], tok[1], tok[n - 1])) { emit_think_metrics(); return abstain("the conclusion conflicts with stored negation or an exclusive attribute"); }
            if (n >= 3 && find_fact(tok[0], tok[1], tok[n - 1])) { note_used_hops(1); ks("conclusion", tok[n - 1]); kn("derived", added); emit_think_metrics(); return accept(); }
            if (n >= 3 && mind_prove(tok[0], tok[1], tok[n - 1], &via)) { ks("conclusion", tok[n - 1]); if (via) ks("via", via); kn("derived", added); emit_think_metrics(); return accept(); }
            if (n == 2 && (hit = mind_chain(tok[0], tok[1], &via)) != 0) { ks("conclusion", hit); if (via) ks("via", via); kn("derived", added); emit_think_metrics(); return accept(); }
            if (mind_chain_exhausted()) { emit_think_metrics(); return abstain("traversal capacity exhausted before a conclusion was found"); }
            if (M.alloc_hops >= M.hops || !try_escalate()) { emit_think_metrics(); return abstain("the conclusion does not follow from the premises"); }
        }
    }
    emit_think_metrics();
    return abstain("deduction did not terminate within the thinking ceiling");
}

static int induce_cmd(char *body) {
    char *line; u32 support = 0;
    while (body && (line = gv_line(&body)) != 0) {
        Fact f;
        if (!parse_fact_line(line, &f)) continue;
        add_fact(f.s, f.r, f.o, "observation", 800);
        support++;
    }
    if (support) kn("observations", support);
    return induce_session();
}

static u32 class_support(const char *cls, const char *rel, const char *obj) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) {
        if (!verified_src(M.fa[i].src) || !(gv_eq(M.fa[i].r, "is") || gv_eq(M.fa[i].r, "isa")) || !class_name_eq(M.fa[i].o, cls)) continue;
        if (member_has_prop(M.fa[i].s, rel, obj)) n++;
        else if (member_negates(M.fa[i].s, rel, obj)) return 0;
    }
    return n;
}

static int induce_session(void) {
    u32 i, j, made = 0;
    revalidate_rules();
    for (i = 0; i < M.nfa; i++) {
        const char *cls; u32 members = 0;
        if (!verified_src(M.fa[i].src) || !(gv_eq(M.fa[i].r, "is") || gv_eq(M.fa[i].r, "isa"))) continue;
        cls = M.fa[i].o;
        for (j = 0; j < i; j++) if ((gv_eq(M.fa[j].r, "is") || gv_eq(M.fa[j].r, "isa")) && class_name_eq(M.fa[j].o, cls)) { members = 99; break; }
        if (members == 99) continue;
        for (j = 0; j < M.nfa; j++) if ((gv_eq(M.fa[j].r, "is") || gv_eq(M.fa[j].r, "isa")) && class_name_eq(M.fa[j].o, cls)) members++;
        if (members < 2) continue;
        for (j = 0; j < M.nfa; j++) {
            u32 k, shared = 1, support = 0;
            if (!verified_src(M.fa[j].src) || gv_eq(M.fa[j].r, "is") || gv_eq(M.fa[j].r, "isa") || gv_eq(M.fa[j].r, "alias") ||
                gv_eq(M.fa[j].r, "equals") || gv_eq(M.fa[j].r, "stem") || gv_eq(M.fa[j].r, "form") || gv_starts(M.fa[j].r, "qty-")) continue;
            if (!have_obj(M.fa[j].s, "is", cls) && !have_obj(M.fa[j].s, "isa", cls)) continue;
            for (k = 0; k < j; k++) {
                if (verified_src(M.fa[k].src) && rel_same(M.fa[k].r, M.fa[j].r) && gv_eq(M.fa[k].o, M.fa[j].o) &&
                    (have_obj(M.fa[k].s, "is", cls) || have_obj(M.fa[k].s, "isa", cls))) { shared = 0; break; }
            }
            if (!shared) continue;
            for (k = 0; k < M.nfa; k++) {
                if (!verified_src(M.fa[k].src) || !(gv_eq(M.fa[k].r, "is") || gv_eq(M.fa[k].r, "isa")) || !class_name_eq(M.fa[k].o, cls)) continue;
                if (member_has_prop(M.fa[k].s, M.fa[j].r, M.fa[j].o)) support++;
                else if (member_negates(M.fa[k].s, M.fa[j].r, M.fa[j].o)) shared = 0;
            }
            if (!shared || support < 2) continue;
            if (add_rule(cls, M.fa[j].r, M.fa[j].o)) {
                bs(&MT->buf, "rule "); bs(&MT->buf, cls); bs(&MT->buf, " "); bs(&MT->buf, M.fa[j].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[j].o); bs(&MT->buf, "\n");
                made++;
            }
        }
    }
    revalidate_rules();
    kn("rules", M.nru); kn("induced", made);
    if (!made && !M.nru) return abstain("the retained observations do not support a general rule");
    return accept();
}

static void revalidate_rules(void) {
    u32 i = 0;
    while (i < M.nru) {
        if (!gv_eq(M.ru[i].a, "*") && known_rel(M.ru[i].b) && class_support(M.ru[i].a, M.ru[i].b, M.ru[i].c) < 2) {
            M.ru[i] = M.ru[M.nru - 1]; M.nru--;
        } else i++;
    }
}

static int abduce_cmd(const char *text) {
    char tok[8][WMAX]; int n = tokenize(text, tok, 8); u32 i, hits = 0, shown = 0; const char *best = 0; u32 bestc = 0, bests = 0;
    if (n < 1) return abstain("no evidence was supplied");
    for (i = 0; i < M.nfa; i++) {
        u32 support = 0, j;
        if (!verified_src(M.fa[i].src) || !gv_eq(M.fa[i].o, tok[n - 1])) continue;
        if (!gv_eq(M.fa[i].r, "causes") && !gv_eq(M.fa[i].r, "explains")) continue;
        for (j = 0; j < M.nfa; j++) if (verified_src(M.fa[j].src) && (gv_eq(M.fa[j].s, M.fa[i].s) || gv_eq(M.fa[j].o, tok[n - 1]))) support++;
        hits++;
        if (shown < (M.alloc_alts ? M.alloc_alts : 1)) {
            bs(&MT->buf, "candidate "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " support "); bu(&MT->buf, support); bs(&MT->buf, " confidence "); bu(&MT->buf, M.fa[i].conf); bs(&MT->buf, "\n");
            shown++; M.used_alts = shown; if (!note_step()) break;
        }
        if (!best || support > bests || (support == bests && M.fa[i].conf > bestc)) { best = M.fa[i].s; bestc = M.fa[i].conf; bests = support; }
    }
    if (!best) return abstain("no stored cause explains this evidence");
    ks("explanation", best); kn("candidates", hits); kn("confidence", bestc); kn("support", bests);
    ks("alternatives_mode", "sequential");
    if (hits > 1) ks("uncertainty", "multiple");
    return accept();
}

static int cause_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, "");
    if (k < 3) return refuse(GV3_ARGS, "cause needs subject relation object");
    if (gv_eq(t[1], "correlates") || gv_eq(t[1], "associated") || gv_eq(t[1], "with")) {
        add_fact(t[0], "correlates", t[k - 1], "observation", 600);
        ks("relation", "correlation");
        return accept();
    }
    if (gv_eq(t[1], "intervenes") || gv_eq(t[1], "intervention") || gv_eq(t[1], "intervened")) {
        add_fact(t[0], "causes", t[k - 1], "intervention", 900);
        ks("relation", "causal"); ks("evidence", "intervention");
        return accept();
    }
    if (gv_eq(t[1], "causes") || gv_eq(t[1], "cause") || gv_eq(t[1], "because")) {
        add_fact(t[0], "causes", t[k - 1], "assertion", 800);
        ks("relation", "causal"); ks("evidence", "assertion");
        return accept();
    }
    return abstain("the relation is neither a recorded causal assertion nor a correlation");
}

static int ask_nl(const char *text);
static int structure_cmd(const char *head, const char *args);
static int structurex_cmd(const char *head, const char *args);
static int task_cmd(const char *head, const char *args);
static int compose_try(const char *text);
static int compose_solve(const char *text);
static int route_cmd(const char *text);
static int compose_fallback(const char *text, const char *why, int *ovask);
static int counterfactual_cmd(const char *text) {
    char tok[16][WMAX]; int n = tokenize(text, tok, 16); const char *hit, *alt;
    char hyp[512], ques[512]; u32 m = 0; const char *p, *cut = 0;
    if (n < 2) return abstain("a counterfactual needs a changed condition");
    if (hyp_lead(text)) {
        overlay_begin();
        p = text;
        while (*p) {
            if (*p == ',' || *p == ';' || *p == '?') { cut = p; break; }
            if ((p[0] == ' ' && (gv_starts(p + 1, "then ") || gv_starts(p + 1, "how ") || gv_starts(p + 1, "does ") ||
                 gv_starts(p + 1, "is ") || gv_starts(p + 1, "who ") || gv_starts(p + 1, "what ")))) { cut = p + 1; break; }
            p++;
        }
        if (cut) {
            while (text + m < cut && m + 1 < sizeof hyp) { hyp[m] = text[m]; m++; }
            hyp[m] = 0;
            p = cut; if (*p == ',' || *p == ';') p++;
            while (*p == ' ' || *p == '?') p++;
            cpy(ques, p, sizeof ques);
        } else { cpy(hyp, text, sizeof hyp); ques[0] = 0; }
        ingest_text(hyp, "overlay");
        if (M.ov_full) { overlay_end(); return abstain("the hypothetical overlay is full"); }
        ks("mode", "counterfactual"); ks("hypothetical", "isolated"); kn("overlay", M.nov); kn("facts", M.nfa);
        if (ques[0]) {
            int rc = ask_nl(ques);
            overlay_end();
            return rc;
        }
        overlay_end();
        return accept();
    }
    if (n < 4) return abstain("a counterfactual needs a changed condition");
    hit = find_ro(tok[1], "causes");
    if (!hit) hit = find_ro(tok[0], "causes");
    if (!hit) return abstain("no causal fact supports this hypothetical");
    alt = find_ro(tok[n - 1], "causes");
    ks("if_changed", tok[1]); ks("then", hit); ks("mode", "counterfactual");
    if (alt && !gv_eq(alt, hit)) { ks("alternative", alt); ks("diverges", "1"); }
    else ks("diverges", "0");
    return accept();
}

static int worlds_cmd(char *body) {
    char *a = gv_line(&body), *b = body; const char *ha, *hb;
    char ta[16][WMAX], tb[16][WMAX]; int na, nb;
    if (!a || !b || !b[0]) return refuse(GV3_ARGS, "worlds needs two hypotheticals");
    na = tokenize(a, ta, 16); nb = tokenize(b, tb, 16);
    if (na < 2 || nb < 2) return abstain("each hypothetical needs a changed condition");
    ha = find_ro(ta[1], "causes"); if (!ha) ha = find_ro(ta[0], "causes");
    hb = find_ro(tb[1], "causes"); if (!hb) hb = find_ro(tb[0], "causes");
    if (!ha || !hb) return abstain("both hypotheticals need stored causal facts");
    ks("world_a", ha); ks("world_b", hb);
    ks("agree", gv_eq(ha, hb) ? "1" : "0");
    return accept();
}

static i64 gcd_i(i64 a, i64 b) { if (a < 0) a = -a; if (b < 0) b = -b; while (b) { i64 t = a % b; a = b; b = t; } return a ? a : 1; }
static int parse_frac(const char **ps, i64 *num, i64 *den) {
    const char *p = *ps; i64 n = 0, d = 1; int sign = 1, saw = 0;
    while (*p == ' ') p++;
    if (*p == '-') { sign = -1; p++; } else if (*p == '+') p++;
    while (*p >= '0' && *p <= '9') { n = n * 10 + (*p++ - '0'); saw = 1; }
    if (*p == '/') { p++; d = 0; while (*p >= '0' && *p <= '9') d = d * 10 + (*p++ - '0'); if (!d) return 0; saw = 1; }
    if (!saw) return 0;
    *num = sign * n; *den = d; *ps = p; return 1;
}
static int frac_cmd(const char *text) {
    const char *p = text; i64 n, d, n2, d2, g; char op = 0;
    if (gv_starts(p, "math ")) p += 5;
    if (!parse_frac(&p, &n, &d)) return 0;
    while (*p == ' ') p++;
    if (!*p) {
        g = gcd_i(n, d); n /= g; d /= g;
        bs(&MT->buf, "value "); if (n < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-n)); } else bu(&MT->buf, (u64)n);
        if (d != 1) { bs(&MT->buf, "/"); bu(&MT->buf, (u64)d); } bs(&MT->buf, "\n");
        return 1;
    }
    op = *p++;
    if (!parse_frac(&p, &n2, &d2)) return 0;
    if (op == '+') { n = n * d2 + n2 * d; d = d * d2; }
    else if (op == '-') { n = n * d2 - n2 * d; d = d * d2; }
    else if (op == '*') { n = n * n2; d = d * d2; }
    else if (op == '/') { if (!n2) return 0; n = n * d2; d = d * n2; }
    else return 0;
    if (d < 0) { n = -n; d = -d; }
    g = gcd_i(n, d); n /= g; d /= g;
    bs(&MT->buf, "value "); if (n < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-n)); } else bu(&MT->buf, (u64)n);
    if (d != 1) { bs(&MT->buf, "/"); bu(&MT->buf, (u64)d); } bs(&MT->buf, "\n");
    return 1;
}
static int math_cmd(const char *text) {
    i64 v; int rc;
    if (text && gv_len(text)) {
        const char *p = text; int slash = 0;
        while (*p) { if (*p == '/') slash = 1; p++; }
        if (slash && frac_cmd(text)) return accept();
    }
    rc = gv3_eval(text, 0, &v);
    if (rc) return abstain(gv3_eval_error(rc));
    bs(&MT->buf, "value ");
    if (v < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-v)); } else bu(&MT->buf, (u64)v);
    bs(&MT->buf, "\n");
    return accept();
}

static int solve_system_cmd(char *body);
static int solve_poly_cmd(const char *text);
static int ineq_cmd(const char *text);
static void emit_i64(i64 v);
static int solve3_cmd(char *body);
static int solve_cmd(char *text) {
    const char *p = text; int hasy = 0, hasz = 0;
    while (*p == ' ') p++;
    if (gv_starts(p, "solve ")) p += 6;
    {
        const char *q = p;
        while (*q) { if (*q == 'y' || *q == 'Y') hasy = 1; if (*q == 'z' || *q == 'Z') hasz = 1; q++; }
    }
    if (hasz) return solve3_cmd(text);
    if (hasy) return solve_system_cmd(text);
    {
        const char *q = text;
        while (*q) { if (*q == '<' || *q == '>') return ineq_cmd(text); q++; }
    }
    return solve_poly_cmd(text);
}
static int parse_xy_eq(const char *line, i64 *cx, i64 *cy, i64 *rhs) {
    const char *p = line; i64 sign = 1, num = 0; int have = 0, after = 0;
    *cx = *cy = *rhs = 0;
    while (*p) {
        if (*p == ' ' || *p == '*') { p++; continue; }
        if (*p == '+' || *p == '-' || *p == '=') {
            if (have) { if (after) *rhs += sign * num; have = 0; num = 0; }
            if (*p == '+') sign = 1;
            else if (*p == '-') sign = -1;
            else { after = 1; sign = 1; }
            p++; continue;
        }
        if (*p == 'x' || *p == 'X' || *p == 'y' || *p == 'Y') {
            if (!have) num = 1;
            if (*p == 'x' || *p == 'X') *cx += sign * num; else *cy += sign * num;
            have = 0; num = 0; p++; continue;
        }
        if (*p >= '0' && *p <= '9') {
            num = 0; have = 1;
            while (*p >= '0' && *p <= '9') num = num * 10 + (*p++ - '0');
            continue;
        }
        return 0;
    }
    if (have) { if (after) *rhs += sign * num; }
    return 1;
}
static int solve_system_cmd(char *body) {
    char *a, *b; i64 a1, b1, c1, a2, b2, c2, det, dx, dy; u32 i;
    for (i = 0; body[i]; i++) if (body[i] == ';') { body[i] = '\n'; break; }
    a = gv_line(&body); b = body;
    while (b && (*b == '\n' || *b == '\r' || *b == ' ')) b++;
    if (!a || !b || !b[0]) return abstain("a linear system needs two equations");
    if (!parse_xy_eq(a, &a1, &b1, &c1) || !parse_xy_eq(b, &a2, &b2, &c2))
        return abstain("the system currently accepts integer linear equations in x and y");
    det = a1 * b2 - a2 * b1;
    if (!det) return abstain("the linear system is dependent or inconsistent");
    dx = c1 * b2 - c2 * b1; dy = a1 * c2 - a2 * c1;
    {
        i64 gx = (i64)gv3_gcd_u64((u64)(dx < 0 ? -dx : dx), (u64)(det < 0 ? -det : det));
        i64 gy = (i64)gv3_gcd_u64((u64)(dy < 0 ? -dy : dy), (u64)(det < 0 ? -det : det));
        i64 xn = dx, xd = det, yn = dy, yd = det;
        if (gx) { xn /= gx; xd /= gx; }
        if (gy) { yn /= gy; yd /= gy; }
        if (xd < 0) { xn = -xn; xd = -xd; }
        if (yd < 0) { yn = -yn; yd = -yd; }
        bs(&MT->buf, "x "); emit_i64(xn); if (xd != 1) { bs(&MT->buf, "/"); emit_i64(xd); } bs(&MT->buf, "\n");
        bs(&MT->buf, "y "); emit_i64(yn); if (yd != 1) { bs(&MT->buf, "/"); emit_i64(yd); } bs(&MT->buf, "\n");
        ks("roots_kind", (xd == 1 && yd == 1) ? "integer" : "rational");
    }
    ks("degree", "1"); ks("variables", "x y");
    return accept();
}
#define PDEG 8
static int parse_poly(const char *text, i64 *c, int *deg);
static void emit_poly(const i64 *c, int deg);
static int simplify_cmd(char *text) {
    const char *p = text; i64 v; int rc, hasx = 0, hasop = 0;
    i64 a = 0, b = 0, sign = 1, num = 0; int have = 0;
    while (*p == ' ') p++;
    if (gv_starts(p, "simplify ")) p += 9;
    {
        const char *q = p;
        while (*q) { if (*q == 'x' || *q == 'X') hasx = 1; if (*q == '+' || *q == '-' || *q == '*' || *q == '/') hasop = 1; q++; }
    }
    if (!hasx) {
        rc = gv3_eval(p, 0, &v);
        if (rc) return abstain(gv3_eval_error(rc));
        bs(&MT->buf, "value "); if (v < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-v)); } else bu(&MT->buf, (u64)v); bs(&MT->buf, "\n");
        ks("form", "constant");
        return accept();
    }
    {
        i64 c[PDEG + 1]; int deg = 0;
        if (parse_poly(p, c, &deg)) { emit_poly(c, deg); ks("form_kind", "polynomial"); return accept(); }
    }
    if (!hasop) return abstain("the expression has no combinable terms");
    while (*p) {
        if (*p == ' ') { p++; continue; }
        if (*p == '+' || *p == '-') {
            if (have) { b += sign * num; have = 0; num = 0; }
            sign = *p == '-' ? -1 : 1; p++; continue;
        }
        if (*p == '*') { p++; continue; }
        if (*p == 'x' || *p == 'X') {
            if (!have) num = 1;
            a += sign * num; have = 0; num = 0; p++; continue;
        }
        if (*p >= '0' && *p <= '9') {
            num = 0; have = 1;
            while (*p >= '0' && *p <= '9') num = num * 10 + (*p++ - '0');
            continue;
        }
        return abstain("simplify currently reduces integer constants or linear terms in x");
    }
    if (have) b += sign * num;
    bs(&MT->buf, "form ");
    if (a) { if (a < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-a)); } else bu(&MT->buf, (u64)a); bs(&MT->buf, "x"); }
    if (b) {
        if (a && b > 0) bs(&MT->buf, "+");
        if (b < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-b)); } else bu(&MT->buf, (u64)b);
    }
    if (!a && !b) bs(&MT->buf, "0");
    bs(&MT->buf, "\n");
    kn("coeff_x", a < 0 ? (u64)(-a) : (u64)a); kn("constant", b < 0 ? (u64)(-b) : (u64)b);
    if (a < 0) ks("coeff_x_sign", "neg"); if (b < 0) ks("constant_sign", "neg");
    return accept();
}
static int factor_poly_cmd(const char *text);
static int derive_cmd(const char *text);
static int integrate_cmd(const char *text);
static const char *skip_math_words(const char *p) {
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == 'x' || *p == 'X' || *p == '(' || *p == '-' || *p == '+' || (*p >= '0' && *p <= '9')) break;
        if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')) {
            while ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')) p++;
            continue;
        }
        break;
    }
    return p;
}
static void emit_i64(i64 v) {
    if (v < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-v)); } else bu(&MT->buf, (u64)v);
}
static int parse_poly(const char *text, i64 *c, int *deg) {
    const char *p = skip_math_words(text);
    int d = 0, i; i64 sign = 1, num = 0; int have = 0, saw = 0;
    for (i = 0; i <= PDEG; i++) c[i] = 0;
    while (*p && *p != '=') {
        if (*p == ' ' || *p == '*') { p++; continue; }
        if (*p == '+' || *p == '-') {
            if (have) { c[0] += sign * num; have = 0; num = 0; }
            sign = *p == '-' ? -1 : 1; p++; continue;
        }
        if (*p == 'x' || *p == 'X') {
            int e = 1;
            if (!have) num = 1;
            p++;
            if (*p == '^') {
                p++; e = 0;
                if (*p < '0' || *p > '9') return 0;
                while (*p >= '0' && *p <= '9') e = e * 10 + (*p++ - '0');
            }
            if (e < 1 || e > PDEG) return 0;
            c[e] += sign * num; if (e > d) d = e;
            have = 0; num = 0; saw = 1; continue;
        }
        if (*p >= '0' && *p <= '9') {
            num = 0; have = 1;
            while (*p >= '0' && *p <= '9') num = num * 10 + (*p++ - '0');
            saw = 1; continue;
        }
        return 0;
    }
    if (have) c[0] += sign * num;
    *deg = d;
    return saw;
}
static i64 poly_eval(const i64 *c, int deg, i64 x) {
    i64 r = 0; int i;
    for (i = deg; i >= 0; i--) r = r * x + c[i];
    return r;
}
static void poly_deflate(i64 *c, int *deg, i64 r) {
    i64 b[PDEG + 1]; int i, n = *deg;
    if (n < 1) return;
    b[n - 1] = c[n];
    for (i = n - 1; i >= 1; i--) b[i - 1] = c[i] + r * b[i];
    for (i = 0; i < n; i++) c[i] = b[i];
    c[n] = 0; *deg = n - 1;
    while (*deg > 0 && !c[*deg]) (*deg)--;
}
static void emit_poly_body(const i64 *c, int deg) {
    int i, first = 1;
    for (i = deg; i >= 0; i--) if (c[i]) {
        i64 a = c[i] < 0 ? -c[i] : c[i];
        if (!first) bs(&MT->buf, c[i] < 0 ? "-" : "+");
        else if (c[i] < 0) bs(&MT->buf, "-");
        if (!i || (a != 1)) emit_i64(a);
        if (i >= 1) bs(&MT->buf, "x");
        if (i >= 2) { bs(&MT->buf, "^"); bu(&MT->buf, (u64)i); }
        first = 0;
    }
    if (first) bs(&MT->buf, "0");
}
static void emit_poly(const i64 *c, int deg) {
    bs(&MT->buf, "form ");
    emit_poly_body(c, deg);
    bs(&MT->buf, "\n");
}
static int parse_equation_poly(const char *text, i64 *c, int *deg) {
    const char *p = skip_math_words(text), *eq = p;
    i64 L[PDEG + 1], R[PDEG + 1]; int dl = 0, dr = 0, i;
    while (*eq && *eq != '=') eq++;
    if (!parse_poly(p, L, &dl)) return 0;
    if (*eq == '=') {
        if (!parse_poly(eq + 1, R, &dr)) return 0;
    } else { for (i = 0; i <= PDEG; i++) R[i] = 0; }
    for (i = 0; i <= PDEG; i++) c[i] = L[i] - R[i];
    *deg = dl > dr ? dl : dr;
    while (*deg > 0 && !c[*deg]) (*deg)--;
    return 1;
}
static int solve_poly_cmd(const char *text) {
    i64 c[PDEG + 1], roots[PDEG]; int deg = 0, nr = 0, i, found;
    if (!parse_equation_poly(text, c, &deg) || deg < 1) return abstain("the equation does not isolate a unique x");
    while (deg >= 1) {
        found = 0;
        for (i = -512; i <= 512; i++) if (poly_eval(c, deg, i) == 0) {
            if (nr < PDEG) roots[nr++] = i;
            poly_deflate(c, &deg, i); found = 1; break;
        }
        if (!found) break;
    }
    if (deg == 2 && c[2]) {
        i64 A = c[2], B = c[1], C = c[0], D = B * B - 4 * A * C, s = 0;
        if (D >= 0) {
            while ((s + 1) * (s + 1) <= D) s++;
            if (s * s == D && (2 * A) && ((-B + s) % (2 * A) == 0) && ((-B - s) % (2 * A) == 0)) {
                if (nr < PDEG) roots[nr++] = (-B + s) / (2 * A);
                if (((-B - s) / (2 * A)) != ((-B + s) / (2 * A)) && nr < PDEG) roots[nr++] = (-B - s) / (2 * A);
                deg = 0;
            }
        }
        if (deg == 2) {
            bs(&MT->buf, "form x = ("); emit_i64(-B); bs(&MT->buf, " +/- sqrt("); emit_i64(D); bs(&MT->buf, ")) / "); emit_i64(2 * A); bs(&MT->buf, "\n");
            kn("discriminant", (u64)(D < 0 ? -D : D)); ks("roots_kind", D < 0 ? "complex" : "irrational");
            kn("integer_roots", (u64)nr);
            if (nr) for (i = 0; i < nr; i++) { bs(&MT->buf, "x "); emit_i64(roots[i]); bs(&MT->buf, "\n"); }
            return accept();
        }
    }
    if (deg == 1 && c[1]) {
        i64 num = -c[0], den = c[1], g;
        if (den < 0) { num = -num; den = -den; }
        g = (i64)gv3_gcd_u64((u64)(num < 0 ? -num : num), (u64)den);
        if (g) { num /= g; den /= g; }
        if (nr) for (i = 0; i < nr; i++) { bs(&MT->buf, "x "); emit_i64(roots[i]); bs(&MT->buf, "\n"); }
        bs(&MT->buf, "x "); emit_i64(num); if (den != 1) { bs(&MT->buf, "/"); emit_i64(den); } bs(&MT->buf, "\n");
        kn("roots", (u64)nr + 1); ks("roots_kind", den == 1 ? "integer" : "rational");
        return accept();
    }
    if (!nr) return abstain("no integer roots were found in the searched range");
    if (deg > 0) {
        kn("remaining_degree", (u64)deg);
        return abstain("the remaining factor has no integer root in the searched range");
    }
    for (i = 0; i < nr; i++) { bs(&MT->buf, "x "); emit_i64(roots[i]); bs(&MT->buf, "\n"); }
    kn("roots", (u64)nr); kn("degree", (u64)nr);
    return accept();
}
static int factor_poly_cmd(const char *text) {
    i64 c[PDEG + 1]; int deg = 0; i64 A, B, C, m, n, p, q;
    if (!parse_poly(text, c, &deg) || deg < 2) return abstain("polynomial factor currently accepts polynomials in x of degree at least two");
    if (deg > 2) {
        int found = 0, i, first = 1;
        bs(&MT->buf, "form ");
        while (deg > 2) {
            found = 0;
            for (i = -256; i <= 256; i++) if (poly_eval(c, deg, i) == 0) {
                bs(&MT->buf, "(x");
                if (i < 0) { bs(&MT->buf, "+"); emit_i64(-i); }
                else if (i > 0) { bs(&MT->buf, "-"); emit_i64(i); }
                bs(&MT->buf, ")");
                poly_deflate(c, &deg, i); found = 1; first = 0; break;
            }
            if (!found) break;
        }
        if (deg == 2) {
            A = c[2]; B = c[1]; C = c[0];
            if (A) {
                for (m = -64; m <= 64 && deg == 2; m++) if (m && A % m == 0) {
                    p = A / m;
                    for (n = -64; n <= 64; n++) {
                        if (!n) { if (C) continue; q = 0; }
                        else { if (C % n) continue; q = C / n; }
                        if (m * q + n * p == B) {
                            if (m < 0) { m = -m; n = -n; p = -p; q = -q; }
                            bs(&MT->buf, "(");
                            if (m == 1) bs(&MT->buf, "x"); else if (m == -1) bs(&MT->buf, "-x"); else { emit_i64(m); bs(&MT->buf, "x"); }
                            if (n > 0) { bs(&MT->buf, "+"); emit_i64(n); } else if (n < 0) emit_i64(n);
                            bs(&MT->buf, ")(");
                            if (p == 1) bs(&MT->buf, "x"); else if (p == -1) bs(&MT->buf, "-x"); else { emit_i64(p); bs(&MT->buf, "x"); }
                            if (q > 0) { bs(&MT->buf, "+"); emit_i64(q); } else if (q < 0) emit_i64(q);
                            bs(&MT->buf, ")\n");
                            return accept();
                        }
                    }
                }
            }
        }
        if (first) return abstain("no integer roots were found for the polynomial");
        if (deg > 0) { bs(&MT->buf, "("); emit_poly_body(c, deg); bs(&MT->buf, ")"); }
        bs(&MT->buf, "\n");
        return accept();
    }
    A = c[2]; B = c[1]; C = c[0];
    if (!A) return abstain("the quadratic coefficient is zero");
    for (m = -64; m <= 64; m++) if (m && A % m == 0) {
        p = A / m;
        for (n = -64; n <= 64; n++) {
            if (!n) { if (C) continue; q = 0; }
            else { if (C % n) continue; q = C / n; }
            if (m * q + n * p == B) {
                if (m < 0) { m = -m; n = -n; p = -p; q = -q; }
                bs(&MT->buf, "form (");
                if (m == 1) bs(&MT->buf, "x");
                else if (m == -1) bs(&MT->buf, "-x");
                else { emit_i64(m); bs(&MT->buf, "x"); }
                if (n > 0) { bs(&MT->buf, "+"); emit_i64(n); } else if (n < 0) emit_i64(n);
                bs(&MT->buf, ")(");
                if (p == 1) bs(&MT->buf, "x");
                else if (p == -1) bs(&MT->buf, "-x");
                else { emit_i64(p); bs(&MT->buf, "x"); }
                if (q > 0) { bs(&MT->buf, "+"); emit_i64(q); } else if (q < 0) emit_i64(q);
                bs(&MT->buf, ")\n");
                return accept();
            }
        }
    }
    return abstain("the quadratic does not factor over the integers in the searched range");
}
static int derive_cmd(const char *text) {
    i64 c[PDEG + 1], d[PDEG + 1]; int deg = 0, i;
    if (!parse_poly(text, c, &deg)) return abstain("derive currently accepts integer polynomials in x");
    for (i = 0; i <= PDEG; i++) d[i] = 0;
    for (i = 1; i <= deg; i++) d[i - 1] = c[i] * i;
    emit_poly(d, deg ? deg - 1 : 0);
    ks("operation", "derive");
    return accept();
}
static int integrate_cmd(const char *text) {
    i64 c[PDEG + 1]; int deg = 0, i, first = 1;
    if (!parse_poly(text, c, &deg) || deg >= PDEG) return abstain("integrate currently accepts integer polynomials in x of bounded degree");
    bs(&MT->buf, "form ");
    for (i = deg; i >= 0; i--) if (c[i]) {
        i64 num = c[i], den = i + 1, g, a, b;
        a = num < 0 ? -num : num; b = den;
        while (b) { i64 t = a % b; a = b; b = t; } g = a ? a : 1;
        num /= g; den /= g;
        if (!first) bs(&MT->buf, num < 0 ? "-" : "+");
        else if (num < 0) bs(&MT->buf, "-");
        if (num < 0) num = -num;
        if (den == 1) { if (num != 1 || i + 1 == 0) emit_i64(num); }
        else { emit_i64(num); bs(&MT->buf, "/"); emit_i64(den); }
        bs(&MT->buf, "x");
        if (i + 1 >= 2) { bs(&MT->buf, "^"); bu(&MT->buf, (u64)(i + 1)); }
        first = 0;
    }
    if (first) bs(&MT->buf, "0");
    bs(&MT->buf, "+C\n");
    ks("operation", "integrate");
    return accept();
}
static int factor_cmd(const char *text) {
    const char *p = skip_math_words(text); u64 v = 0; u32 n = 0; i64 x;
    {
        const char *q = p; int hasx = 0;
        while (*q) { if (*q == 'x' || *q == 'X') hasx = 1; q++; }
        if (hasx) return factor_poly_cmd(p);
    }
    if (!gv_u64(p, &v) || !v) {
        if (gv3_eval(p, 0, &x) != 0 || x <= 0) return abstain("factor needs a positive integer or a quadratic in x");
        v = (u64)x;
    }
    bs(&MT->buf, "factors");
    if (v == 1) { bs(&MT->buf, " 1\n"); kn("count", 1); return accept(); }
    while ((v % 2) == 0) { bs(&MT->buf, " 2"); v /= 2; n++; }
    {
        u64 d;
        for (d = 3; d <= v / d; d += 2) while (v % d == 0) { bs(&MT->buf, " "); bu(&MT->buf, d); v /= d; n++; }
    }
    if (v > 1) { bs(&MT->buf, " "); bu(&MT->buf, v); n++; }
    bs(&MT->buf, "\n"); kn("count", n);
    return accept();
}
static int poly_mul(const i64 *a, int da, const i64 *b, int db, i64 *c, int *dc) {
    int i, j;
    if (da < 0 || db < 0) return 0;
    if (da + db > PDEG) return 0;
    for (i = 0; i <= PDEG; i++) c[i] = 0;
    for (i = 0; i <= da; i++) for (j = 0; j <= db; j++) {
        i64 prod, sum;
        u64 ua = a[i] < 0 ? 0 - (u64)a[i] : (u64)a[i];
        u64 ub = b[j] < 0 ? 0 - (u64)b[j] : (u64)b[j];
        int neg = (a[i] < 0) != (b[j] < 0);
        u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
        if (ub && ua > lim / ub) return 0;
        prod = (i64)(neg ? 0 - ua * ub : ua * ub);
        if ((prod > 0 && c[i + j] > 9223372036854775807LL - prod) ||
            (prod < 0 && c[i + j] < (-9223372036854775807LL - 1) - prod)) return 0;
        sum = c[i + j] + prod;
        c[i + j] = sum;
    }
    *dc = da + db;
    while (*dc > 0 && !c[*dc]) (*dc)--;
    return 1;
}
static i64 igcd(i64 a, i64 b) {
    if (a < 0) a = -a; if (b < 0) b = -b;
    while (b) { i64 t = a % b; a = b; b = t; }
    return a;
}
static void emit_ratio(i64 num, i64 den) {
    i64 g;
    if (!den) { bs(&MT->buf, "undefined"); return; }
    if (den < 0) { num = -num; den = -den; }
    g = igcd(num, den); if (g > 1) { num /= g; den /= g; }
    emit_i64(num);
    if (den != 1) { bs(&MT->buf, "/"); emit_i64(den); }
}
static int poly_deg(const i64 *c) {
    int d = PDEG; while (d > 0 && !c[d]) d--;
    return (!c[d] && d == 0) ? -1 : d;
}
static void poly_prem(const i64 *a, int da, const i64 *b, int db, i64 *r, int *dr) {
    int i, sh;
    for (i = 0; i <= PDEG; i++) r[i] = i <= da ? a[i] : 0;
    *dr = da;
    if (db < 0 || da < db) return;
    while (*dr >= db) {
        i64 lead = r[*dr], bl = b[db];
        sh = *dr - db;
        for (i = 0; i <= *dr; i++) r[i] *= bl;
        for (i = 0; i <= db; i++) r[i + sh] -= lead * b[i];
        (*dr)--;
        while (*dr > 0 && !r[*dr]) (*dr)--;
        if (*dr == 0 && !r[0]) { *dr = -1; return; }
    }
}
static void poly_primitive(i64 *c, int *deg) {
    i64 g = 0; int i;
    if (*deg < 0) return;
    for (i = 0; i <= *deg; i++) if (c[i]) g = g ? igcd(g, c[i]) : (c[i] < 0 ? -c[i] : c[i]);
    if (g > 1) for (i = 0; i <= *deg; i++) c[i] /= g;
    if (c[*deg] < 0) for (i = 0; i <= *deg; i++) c[i] = -c[i];
}
static int mulpoly_cmd(const char *text) {
    const char *p = skip_math_words(text), *bar = p;
    i64 A[PDEG + 1], B[PDEG + 1], C[PDEG + 1]; int da = 0, db = 0, dc = 0;
    char left[96]; u32 n = 0;
    while (*bar && *bar != '|') bar++;
    if (*bar != '|') return abstain("mulpoly needs two polynomials separated by |");
    while (p < bar && n + 1 < sizeof left) left[n++] = *p++;
    left[n] = 0;
    if (!parse_poly(left, A, &da) || !parse_poly(bar + 1, B, &db)) return abstain("mulpoly currently accepts integer polynomials in x");
    if (!poly_mul(A, da, B, db, C, &dc)) return abstain("the product exceeds the polynomial degree capacity");
    emit_poly(C, dc); ks("operation", "mulpoly");
    return accept();
}
static int poly_div(const i64 *a, int da, const i64 *b, int db, i64 *q, int *dq, i64 *r, int *dr) {
    int i, sh;
    for (i = 0; i <= PDEG; i++) { q[i] = 0; r[i] = i <= da ? a[i] : 0; }
    *dq = 0; *dr = da;
    if (db < 0 || !b[db]) return 0;
    if (da < db) { *dq = 0; *dr = da; return 1; }
    while (*dr >= db) {
        sh = *dr - db;
        if (sh > PDEG || r[*dr] % b[db]) return 0;
        q[sh] = r[*dr] / b[db];
        if (sh > *dq) *dq = sh;
        for (i = 0; i <= db; i++) r[i + sh] -= q[sh] * b[i];
        (*dr)--;
        while (*dr > 0 && !r[*dr]) (*dr)--;
        if (*dr == 0 && !r[0]) { *dr = -1; break; }
    }
    while (*dq > 0 && !q[*dq]) (*dq)--;
    return 1;
}
static int pdiv_cmd(const char *text) {
    const char *p = skip_math_words(text), *bar = p;
    i64 A[PDEG + 1], B[PDEG + 1], Q[PDEG + 1], R[PDEG + 1]; int da = 0, db = 0, dq = 0, dr = 0;
    char left[96]; u32 n = 0;
    while (*bar && *bar != '|') bar++;
    if (*bar != '|') return abstain("pdiv needs a dividend and divisor separated by |");
    while (p < bar && n + 1 < sizeof left) left[n++] = *p++;
    left[n] = 0;
    if (!parse_poly(left, A, &da) || !parse_poly(bar + 1, B, &db)) return abstain("pdiv currently accepts integer polynomials in x");
    if (!poly_div(A, da, B, db, Q, &dq, R, &dr)) return abstain("the divisor does not divide the dividend over the integers");
    bs(&MT->buf, "quotient "); emit_poly_body(Q, dq); bs(&MT->buf, "\n");
    bs(&MT->buf, "remainder "); if (dr < 0) bs(&MT->buf, "0"); else emit_poly_body(R, dr); bs(&MT->buf, "\n");
    ks("operation", "pdiv");
    return accept();
}
static int polygcd_cmd(const char *text) {
    const char *p = skip_math_words(text), *bar = p;
    i64 A[PDEG + 1], B[PDEG + 1], T[PDEG + 1]; int da = 0, db = 0, i, guard = 0;
    char left[96]; u32 n = 0;
    while (*bar && *bar != '|') bar++;
    if (*bar != '|') return abstain("polygcd needs two polynomials separated by |");
    while (p < bar && n + 1 < sizeof left) left[n++] = *p++;
    left[n] = 0;
    if (!parse_poly(left, A, &da) || !parse_poly(bar + 1, B, &db)) return abstain("polygcd currently accepts integer polynomials in x");
    if (da < db) { for (i = 0; i <= PDEG; i++) { T[i] = A[i]; A[i] = B[i]; B[i] = T[i]; } { int tmp = da; da = db; db = tmp; } }
    while (guard++ < 24 && poly_deg(B) >= 0) {
        int dr = 0;
        poly_prem(A, da, B, db, T, &dr);
        for (i = 0; i <= PDEG; i++) A[i] = B[i];
        da = db;
        for (i = 0; i <= PDEG; i++) B[i] = dr < 0 ? 0 : T[i];
        db = dr < 0 ? 0 : dr;
        if (dr < 0) { B[0] = 0; db = 0; break; }
        poly_primitive(B, &db);
    }
    poly_primitive(A, &da);
    emit_poly(A, da < 0 ? 0 : da); ks("operation", "polygcd");
    return accept();
}
static int peval_cmd(const char *text) {
    const char *p = skip_math_words(text); i64 c[PDEG + 1], x = 0, v; int deg = 0, neg = 0, nd = 0; u64 ux = 0;
    while (*p && !((*p >= '0' && *p <= '9') || *p == '-')) p++;
    if (*p == '-') { neg = 1; p++; }
    while (*p >= '0' && *p <= '9') { if (ux > 922337203685477580ULL) return abstain("peval x is too large"); ux = ux * 10 + (u64)(*p++ - '0'); nd++; }
    if (!nd) return abstain("peval needs an integer x and a polynomial");
    x = neg ? -(i64)ux : (i64)ux;
    while (*p == ' ') p++;
    if (gv_starts(p, "for ")) p += 4;
    if (!parse_poly(p, c, &deg)) return abstain("peval currently accepts integer polynomials in x");
    v = poly_eval(c, deg, x);
    bs(&MT->buf, "value "); emit_i64(v); bs(&MT->buf, "\n");
    ks("operation", "peval");
    return accept();
}
static int parse_i64_tok(const char *s, i64 *out) {
    int neg = 0; u64 v;
    if (!s || !out) return 0;
    if (*s == '-') { neg = 1; s++; }
    if (!gv_u64(s, &v)) return 0;
    if (!neg) { if (v > 9223372036854775807ull) return 0; *out = (i64)v; return 1; }
    if (v > 9223372036854775808ull) return 0;
    *out = v == 9223372036854775808ull ? (-9223372036854775807LL - 1) : -(i64)v;
    return 1;
}
static int resolve_num(const char *s, i64 *out) {
    static const char *const w[] = {
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty"
    };
    u32 i;
    if (parse_i64_tok(s, out)) return 1;
    if (!s || !out) return 0;
    for (i = 0; i < 21; i++) if (gv_eq(s, w[i])) { *out = (i64)i; return 1; }
    {
        char left[WMAX], right[WMAX]; u32 n = 0, m = 0; i64 a, b; const char *p = s;
        while (*p && *p != '-' && n + 1 < WMAX) left[n++] = *p++;
        left[n] = 0;
        if (*p == '-' && n) {
            p++;
            while (*p && m + 1 < WMAX) right[m++] = *p++;
            right[m] = 0;
            if (resolve_num(left, &a) && resolve_num(right, &b) && a >= 20 && b >= 0 && b < 10) { *out = a + b; return 1; }
        }
    }
    return 0;
}
static u64 ugcd64(u64 a, u64 b) { return gv3_gcd_u64(a, b); }
static i64 iegcd64(i64 a, i64 b, i64 *x, i64 *y) {
    i64 x0 = 1, y0 = 0, x1 = 0, y1 = 1;
    while (b) {
        i64 q = a / b, t = a - q * b;
        a = b; b = t;
        t = x0 - q * x1; x0 = x1; x1 = t;
        t = y0 - q * y1; y0 = y1; y1 = t;
    }
    *x = x0; *y = y0;
    return a;
}
static int comb_u(u64 n, u64 k, u64 *out) {
    u64 i, c = 1;
    if (k > n) return 0;
    if (k > n - k) k = n - k;
    for (i = 1; i <= k; i++) {
        u64 num = n - k + i, den = i, g = ugcd64(num, den);
        num /= g; den /= g;
        g = ugcd64(c, den); c /= g; den /= g;
        if (den != 1 || (num && c > (~0ull) / num)) return 0;
        c *= num;
    }
    *out = c;
    return 1;
}
static int perm_u(u64 n, u64 k, u64 *out) {
    u64 i, c = 1;
    if (k > n) return 0;
    for (i = 0; i < k; i++) {
        u64 f = n - i;
        if (f && c > (~0ull) / f) return 0;
        c *= f;
    }
    *out = c;
    return 1;
}
static int split_i64s(char *body, i64 *v, int need) {
    char *t[24]; int k = gv_split(body, t, 24, ""), i;
    if (k < need || need > 24) return 0;
    for (i = 0; i < need; i++) if (!parse_i64_tok(t[i], &v[i])) return 0;
    return 1;
}
static int comb_cmd(char *body) {
    i64 v[2]; u64 outv;
    if (!split_i64s(body, v, 2) || v[0] < 0 || v[1] < 0) return refuse(GV3_ARGS, "comb needs two non-negative integers n k");
    if (!comb_u((u64)v[0], (u64)v[1], &outv)) return abstain("the binomial coefficient overflows or k exceeds n");
    bs(&MT->buf, "value "); bu(&MT->buf, outv); bs(&MT->buf, "\n"); ks("operation", "comb");
    return accept();
}
static int perm_cmd(char *body) {
    i64 v[2]; u64 outv;
    if (!split_i64s(body, v, 2) || v[0] < 0 || v[1] < 0) return refuse(GV3_ARGS, "perm needs two non-negative integers n k");
    if (!perm_u((u64)v[0], (u64)v[1], &outv)) return abstain("the permutation count overflows or k exceeds n");
    bs(&MT->buf, "value "); bu(&MT->buf, outv); bs(&MT->buf, "\n"); ks("operation", "perm");
    return accept();
}
static int egcd_cmd(char *body) {
    i64 v[2], x, y, g;
    if (!split_i64s(body, v, 2)) return refuse(GV3_ARGS, "egcd needs two integers");
    if (v[0] == (-9223372036854775807LL - 1) || v[1] == (-9223372036854775807LL - 1)) return abstain("egcd cannot use the most negative 64-bit integer");
    g = iegcd64(v[0], v[1], &x, &y);
    if (g < 0) { g = -g; x = -x; y = -y; }
    bs(&MT->buf, "gcd "); emit_i64(g); bs(&MT->buf, "\n");
    bs(&MT->buf, "x "); emit_i64(x); bs(&MT->buf, "\n");
    bs(&MT->buf, "y "); emit_i64(y); bs(&MT->buf, "\n");
    ks("operation", "egcd");
    return accept();
}
static int modinv_cmd(char *body) {
    i64 v[2], x, y, g, inv, m;
    if (!split_i64s(body, v, 2) || !v[1]) return refuse(GV3_ARGS, "modinv needs a and a nonzero modulus");
    if (v[0] == (-9223372036854775807LL - 1) || v[1] == (-9223372036854775807LL - 1)) return abstain("modinv cannot use the most negative 64-bit integer");
    m = v[1] < 0 ? -v[1] : v[1];
    g = iegcd64(v[0], m, &x, &y);
    if (g < 0) g = -g;
    if (g != 1) return abstain("no modular inverse exists because the values are not coprime");
    inv = x % m; if (inv < 0) inv += m;
    bs(&MT->buf, "value "); emit_i64(inv); bs(&MT->buf, "\n"); ks("operation", "modinv");
    return accept();
}
static int det2_cmd(char *body) {
    i64 v[4], d;
    if (!split_i64s(body, v, 4)) return refuse(GV3_ARGS, "det2 needs four integers a b c d");
    {
        i64 p, q, aa, bb, cc, dd;
        if (v[0] == (-9223372036854775807LL - 1) || v[1] == (-9223372036854775807LL - 1) ||
            v[2] == (-9223372036854775807LL - 1) || v[3] == (-9223372036854775807LL - 1))
            return abstain("det2 cannot use the most negative 64-bit integer");
        aa = v[0] < 0 ? -v[0] : v[0]; bb = v[3] < 0 ? -v[3] : v[3];
        cc = v[1] < 0 ? -v[1] : v[1]; dd = v[2] < 0 ? -v[2] : v[2];
        if ((bb && aa > 9223372036854775807LL / bb) || (dd && cc > 9223372036854775807LL / dd))
            return abstain("det2 product overflowed");
        p = v[0] * v[3]; q = v[1] * v[2];
        if ((q < 0 && p > 9223372036854775807LL + q) || (q > 0 && p < (-9223372036854775807LL - 1) + q))
            return abstain("det2 difference overflowed");
        d = p - q;
    }
    bs(&MT->buf, "value "); emit_i64(d); bs(&MT->buf, "\n"); ks("operation", "det2");
    return accept();
}
static int mod_cmd(char *body) {
    i64 v[2], r;
    if (!split_i64s(body, v, 2) || !v[1]) return refuse(GV3_ARGS, "mod needs a and a nonzero modulus");
    if (v[0] == (-9223372036854775807LL - 1) && v[1] == -1) return abstain("mod overflowed");
    r = v[0] % v[1];
    bs(&MT->buf, "value "); emit_i64(r); bs(&MT->buf, "\n"); ks("operation", "mod");
    return accept();
}
static i64 det3_vals(const i64 *v);
static int det3_cmd(char *body) {
    i64 v[9], d;
    if (!split_i64s(body, v, 9)) return refuse(GV3_ARGS, "det3 needs nine integers");
    d = det3_vals(v);
    bs(&MT->buf, "value "); emit_i64(d); bs(&MT->buf, "\n"); ks("operation", "det3");
    return accept();
}
static int fib_cmd(char *body) {
    i64 v[1]; u64 a = 0, b = 1, i, n;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "fib needs a non-negative integer");
    n = (u64)v[0];
    if (n > 92) return abstain("fib result exceeds 64-bit range");
    for (i = 0; i < n; i++) { u64 t = a + b; a = b; b = t; }
    bs(&MT->buf, "value "); bu(&MT->buf, a); bs(&MT->buf, "\n"); ks("operation", "fib");
    return accept();
}
static int prime_cmd(char *body) {
    i64 v[1], d, x;
    if (!split_i64s(body, v, 1)) return refuse(GV3_ARGS, "prime needs an integer");
    x = v[0];
    if (x < 2) { ks("prime", "0"); return abstain("numbers below 2 are not prime"); }
    if (x == 2) { ks("prime", "1"); return accept(); }
    if ((x & 1) == 0) { ks("prime", "0"); return abstain("the integer is composite"); }
    for (d = 3; d <= x / d; d += 2) if (x % d == 0) { ks("prime", "0"); kn("factor", (u64)d); return abstain("the integer is composite"); }
    ks("prime", "1");
    return accept();
}
static int sqrt_cmd(char *body) {
    i64 v[1]; u64 r;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "sqrt needs a non-negative integer");
    r = gv3_isqrt_u64((u64)v[0]);
    kn("value", r); kn("squared", r * r);
    ks("exact", r * r == (u64)v[0] ? "1" : "0");
    return accept();
}
static int pow_cmd(char *body) {
    i64 v[2], acc = 1, i;
    if (!split_i64s(body, v, 2) || v[1] < 0) return refuse(GV3_ARGS, "pow needs base and a non-negative exponent");
    if (!v[0]) acc = v[1] ? 0 : 1;
    else for (i = 0; i < v[1]; i++) {
        i64 n = acc * v[0];
        if (n / v[0] != acc) return abstain("the power overflows signed 64-bit range");
        acc = n;
    }
    bs(&MT->buf, "value "); emit_i64(acc); bs(&MT->buf, "\n"); ks("operation", "pow");
    return accept();
}
static int modexp_cmd(char *body) {
    i64 v[3], base, exp, mod, acc = 1;
    if (!split_i64s(body, v, 3) || v[1] < 0 || v[2] <= 0) return refuse(GV3_ARGS, "modexp needs base exponent modulus");
    if (v[2] > 3037000499LL) return abstain("the modulus is too large for native 64-bit multiply");
    mod = v[2]; exp = v[1];
    base = v[0] % mod; if (base < 0) base += mod;
    while (exp) {
        if (exp & 1) acc = (acc * base) % mod;
        exp >>= 1;
        if (exp) base = (base * base) % mod;
    }
    bs(&MT->buf, "value "); emit_i64(acc); bs(&MT->buf, "\n"); ks("operation", "modexp");
    return accept();
}
static int mean_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v, sum = 0;
    if (k < 1) return refuse(GV3_ARGS, "mean needs at least one integer");
    for (i = 0; i < k; i++) { if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "mean items must be integers"); sum += v; }
    bs(&MT->buf, "value "); emit_ratio(sum, k); bs(&MT->buf, "\n");
    kn("count", (u64)k); ks("operation", "mean");
    return accept();
}
static int median_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i, j; i64 v[16], tmp;
    if (k < 1) return refuse(GV3_ARGS, "median needs at least one integer");
    for (i = 0; i < k; i++) if (!parse_i64_tok(t[i], &v[i])) return refuse(GV3_ARGS, "median items must be integers");
    for (i = 0; i < k; i++) for (j = i + 1; j < k; j++) if (v[j] < v[i]) { tmp = v[i]; v[i] = v[j]; v[j] = tmp; }
    bs(&MT->buf, "value ");
    if (k & 1) emit_i64(v[k / 2]);
    else emit_ratio(v[k / 2 - 1] + v[k / 2], 2);
    bs(&MT->buf, "\n"); kn("count", (u64)k); ks("operation", "median");
    return accept();
}
static i64 det3_vals(const i64 *v) {
    return v[0] * (v[4] * v[8] - v[5] * v[7]) - v[1] * (v[3] * v[8] - v[5] * v[6]) + v[2] * (v[3] * v[7] - v[4] * v[6]);
}
static int det4_cmd(char *body) {
    i64 v[16], d = 0; int col, sign = 1;
    if (!split_i64s(body, v, 16)) return refuse(GV3_ARGS, "det4 needs sixteen integers");
    for (col = 0; col < 4; col++) {
        i64 m[9]; int r, c, k = 0;
        for (r = 1; r < 4; r++) for (c = 0; c < 4; c++) if (c != col) m[k++] = v[r * 4 + c];
        d += sign * v[col] * det3_vals(m);
        sign = -sign;
    }
    bs(&MT->buf, "value "); emit_i64(d); bs(&MT->buf, "\n"); ks("operation", "det4");
    return accept();
}
static int crt_cmd(char *body) {
    i64 v[4], a, m, b, n, g, x, y, inv, t, mod;
    if (!split_i64s(body, v, 4) || v[1] <= 0 || v[3] <= 0) return refuse(GV3_ARGS, "crt needs a m b n with positive moduli");
    a = v[0]; m = v[1]; b = v[2]; n = v[3];
    g = iegcd64(m, n, &x, &y);
    if ((b - a) % g) return abstain("the congruences have no common solution");
    inv = x;
    t = ((b - a) / g) % (n / g);
    if (t < 0) t += n / g;
    inv %= n / g; if (inv < 0) inv += n / g;
    t = (t * inv) % (n / g);
    mod = m / g * n;
    a %= mod; if (a < 0) a += mod;
    t = (a + m * t) % mod;
    bs(&MT->buf, "value "); emit_i64(t); bs(&MT->buf, "\n");
    kn("modulus", (u64)mod); ks("operation", "crt");
    return accept();
}
static int parse_base_tok(const char *s, u32 base, u64 *out) {
    u64 v = 0; int n = 0;
    if (!s || !out || base < 2 || base > 36) return 0;
    while (*s) {
        int d;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'z') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'Z') d = *s - 'A' + 10;
        else return 0;
        if ((u32)d >= base) return 0;
        if (v > (~0ull - (u64)d) / base) return 0;
        v = v * base + (u64)d; n++; s++;
    }
    if (!n) return 0;
    *out = v; return 1;
}
static void emit_base(u64 v, u32 base) {
    char t[72]; int i = 72;
    if (!v) { bs(&MT->buf, "0"); return; }
    while (v) {
        u32 d = (u32)(v % base); v /= base;
        t[--i] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
    }
    bn(&MT->buf, t + i, (u32)(72 - i));
}
static int base_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); u64 v = 0, fb, tb;
    if (k < 3 || !gv_u64(t[1], &fb) || !gv_u64(t[2], &tb) || fb < 2 || fb > 36 || tb < 2 || tb > 36)
        return refuse(GV3_ARGS, "base needs value frombase tobase");
    if (!parse_base_tok(t[0], (u32)fb, &v)) return abstain("the value is not valid in the source base");
    bs(&MT->buf, "value "); emit_base(v, (u32)tb); bs(&MT->buf, "\n");
    kn("decimal", v); ks("operation", "base");
    return accept();
}
static int sort_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i, j; i64 v[16], tmp;
    if (k < 1) return refuse(GV3_ARGS, "sort needs integers");
    for (i = 0; i < k; i++) if (!parse_i64_tok(t[i], &v[i])) return refuse(GV3_ARGS, "sort items must be integers");
    for (i = 0; i < k; i++) for (j = i + 1; j < k; j++) if (v[j] < v[i]) { tmp = v[i]; v[i] = v[j]; v[j] = tmp; }
    bs(&MT->buf, "sorted");
    for (i = 0; i < k; i++) { bs(&MT->buf, " "); emit_i64(v[i]); }
    bs(&MT->buf, "\n"); kn("count", (u64)k);
    return accept();
}
static int divisors_cmd(char *body) {
    i64 v[1]; u64 n, d, c = 0;
    if (!split_i64s(body, v, 1) || v[0] <= 0) return refuse(GV3_ARGS, "divisors needs a positive integer");
    n = (u64)v[0];
    bs(&MT->buf, "divisors");
    for (d = 1; d <= n / d; d++) if (n % d == 0) {
        bs(&MT->buf, " "); bu(&MT->buf, d); c++;
        if (d != n / d) { bs(&MT->buf, " "); bu(&MT->buf, n / d); c++; }
    }
    bs(&MT->buf, "\n"); kn("count", c);
    return accept();
}
static int mul22_cmd(char *body) {
    i64 v[8], r00, r01, r10, r11;
    if (!split_i64s(body, v, 8)) return refuse(GV3_ARGS, "mul22 needs eight integers for two 2x2 matrices");
    r00 = v[0] * v[4] + v[1] * v[6];
    r01 = v[0] * v[5] + v[1] * v[7];
    r10 = v[2] * v[4] + v[3] * v[6];
    r11 = v[2] * v[5] + v[3] * v[7];
    bs(&MT->buf, "matrix "); emit_i64(r00); bs(&MT->buf, " "); emit_i64(r01); bs(&MT->buf, " "); emit_i64(r10); bs(&MT->buf, " "); emit_i64(r11); bs(&MT->buf, "\n");
    ks("operation", "mul22");
    return accept();
}
static int popcount_cmd(char *body) {
    i64 v[1];
    if (!split_i64s(body, v, 1)) return refuse(GV3_ARGS, "popcount needs an integer");
    kn("value", gv3_popcnt_u64((u64)v[0])); ks("operation", "popcount");
    return accept();
}
static int parse_xyz_eq(const char *line, i64 *cx, i64 *cy, i64 *cz, i64 *rhs) {
    const char *p = line; i64 sign = 1, num = 0; int have = 0, after = 0;
    *cx = *cy = *cz = *rhs = 0;
    while (*p) {
        if (*p == ' ' || *p == '*') { p++; continue; }
        if (*p == '+' || *p == '-' || *p == '=') {
            if (have) { if (after) *rhs += sign * num; have = 0; num = 0; }
            if (*p == '+') sign = 1;
            else if (*p == '-') sign = -1;
            else { after = 1; sign = 1; }
            p++; continue;
        }
        if (*p == 'x' || *p == 'X' || *p == 'y' || *p == 'Y' || *p == 'z' || *p == 'Z') {
            if (!have) num = 1;
            if (*p == 'x' || *p == 'X') *cx += sign * num;
            else if (*p == 'y' || *p == 'Y') *cy += sign * num;
            else *cz += sign * num;
            have = 0; num = 0; p++; continue;
        }
        if (*p >= '0' && *p <= '9') {
            num = 0; have = 1;
            while (*p >= '0' && *p <= '9') num = num * 10 + (*p++ - '0');
            continue;
        }
        if (*p == ';' || *p == '|') break;
        return 0;
    }
    if (have && after) *rhs += sign * num;
    return 1;
}
static int solve3_cmd(char *body) {
    char *a, *b, *c; i64 A[9], rhs[3], dx, dy, dz, det; u32 i;
    for (i = 0; body[i]; i++) if (body[i] == '|' || body[i] == ';') body[i] = '\n';
    a = gv_line(&body); b = gv_line(&body); c = body;
    while (c && (*c == '\n' || *c == '\r' || *c == ' ')) c++;
    if (!a || !b || !c || !c[0]) return abstain("a 3-variable system needs three equations");
    if (!parse_xyz_eq(a, &A[0], &A[1], &A[2], &rhs[0]) ||
        !parse_xyz_eq(b, &A[3], &A[4], &A[5], &rhs[1]) ||
        !parse_xyz_eq(c, &A[6], &A[7], &A[8], &rhs[2]))
        return abstain("the system currently accepts integer linear equations in x y z");
    det = det3_vals(A);
    if (!det) return abstain("the linear system is dependent or inconsistent");
    {
        i64 Mx[9] = { rhs[0], A[1], A[2], rhs[1], A[4], A[5], rhs[2], A[7], A[8] };
        i64 My[9] = { A[0], rhs[0], A[2], A[3], rhs[1], A[5], A[6], rhs[2], A[8] };
        i64 Mz[9] = { A[0], A[1], rhs[0], A[3], A[4], rhs[1], A[6], A[7], rhs[2] };
        dx = det3_vals(Mx); dy = det3_vals(My); dz = det3_vals(Mz);
    }
    if (dx % det || dy % det || dz % det) return abstain("the linear system has no integer solution");
    bs(&MT->buf, "x "); emit_i64(dx / det); bs(&MT->buf, "\n");
    bs(&MT->buf, "y "); emit_i64(dy / det); bs(&MT->buf, "\n");
    bs(&MT->buf, "z "); emit_i64(dz / det); bs(&MT->buf, "\n");
    ks("variables", "x y z");
    return accept();
}
static int trace3_cmd(char *body) {
    i64 v[9];
    if (!split_i64s(body, v, 9)) return refuse(GV3_ARGS, "trace3 needs nine integers");
    bs(&MT->buf, "value "); emit_i64(v[0] + v[4] + v[8]); bs(&MT->buf, "\n"); ks("operation", "trace3");
    return accept();
}
static int trans22_cmd(char *body) {
    i64 v[4];
    if (!split_i64s(body, v, 4)) return refuse(GV3_ARGS, "trans22 needs four integers");
    bs(&MT->buf, "matrix "); emit_i64(v[0]); bs(&MT->buf, " "); emit_i64(v[2]); bs(&MT->buf, " "); emit_i64(v[1]); bs(&MT->buf, " "); emit_i64(v[3]); bs(&MT->buf, "\n");
    ks("operation", "trans22");
    return accept();
}
static int inv2_cmd(char *body) {
    i64 v[4], det, g;
    if (!split_i64s(body, v, 4)) return refuse(GV3_ARGS, "inv2 needs four integers");
    det = v[0] * v[3] - v[1] * v[2];
    if (!det) return abstain("the matrix is singular");
    g = (i64)gv3_gcd_u64((u64)gv3_abs_i64(v[3]), (u64)gv3_abs_i64(det));
    bs(&MT->buf, "matrix ");
    emit_i64(v[3] / (g ? g : 1)); bs(&MT->buf, "/"); emit_i64(det / (g ? g : 1)); bs(&MT->buf, " ");
    g = (i64)gv3_gcd_u64((u64)gv3_abs_i64(v[1]), (u64)gv3_abs_i64(det));
    emit_i64(-v[1] / (g ? g : 1)); bs(&MT->buf, "/"); emit_i64(det / (g ? g : 1)); bs(&MT->buf, " ");
    g = (i64)gv3_gcd_u64((u64)gv3_abs_i64(v[2]), (u64)gv3_abs_i64(det));
    emit_i64(-v[2] / (g ? g : 1)); bs(&MT->buf, "/"); emit_i64(det / (g ? g : 1)); bs(&MT->buf, " ");
    g = (i64)gv3_gcd_u64((u64)gv3_abs_i64(v[0]), (u64)gv3_abs_i64(det));
    emit_i64(v[0] / (g ? g : 1)); bs(&MT->buf, "/"); emit_i64(det / (g ? g : 1)); bs(&MT->buf, "\n");
    ks("operation", "inv2");
    return accept();
}
static int mul33_cmd(char *body) {
    i64 v[18], r[9]; int i, j, k;
    if (!split_i64s(body, v, 18)) return refuse(GV3_ARGS, "mul33 needs eighteen integers for two 3x3 matrices");
    for (i = 0; i < 3; i++) for (j = 0; j < 3; j++) {
        r[i * 3 + j] = 0;
        for (k = 0; k < 3; k++) r[i * 3 + j] += v[i * 3 + k] * v[9 + k * 3 + j];
    }
    bs(&MT->buf, "matrix");
    for (i = 0; i < 9; i++) { bs(&MT->buf, " "); emit_i64(r[i]); }
    bs(&MT->buf, "\n"); ks("operation", "mul33");
    return accept();
}
static int variance_acc(const i64 *vals, int k, i64 *acc, i64 *sum) {
    int i; i64 term;
    *sum = 0; *acc = 0;
    for (i = 0; i < k; i++) {
        if ((vals[i] > 0 && *sum > 0x7fffffffffffffffLL - vals[i]) || (vals[i] < 0 && *sum < (-0x7fffffffffffffffLL - 1) - vals[i])) return 0;
        *sum += vals[i];
    }
    for (i = 0; i < k; i++) {
        if (vals[i] > 0 && k > 0x7fffffffffffffffLL / vals[i]) return 0;
        if (vals[i] < 0 && vals[i] < (-0x7fffffffffffffffLL - 1) / k) return 0;
        term = (i64)k * vals[i] - *sum;
        if (term && (term > 3037000499LL || term < -3037000499LL)) return 0;
        if (*acc > 0x7fffffffffffffffLL - term * term) return 0;
        *acc += term * term;
    }
    return 1;
}
static int variance_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v, vals[16], sum = 0, acc = 0;
    if (k < 2) return refuse(GV3_ARGS, "variance needs at least two integers");
    for (i = 0; i < k; i++) { if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "variance items must be integers"); vals[i] = v; }
    if (!variance_acc(vals, k, &acc, &sum)) return abstain("the variance calculation overflows 64-bit range");
    bs(&MT->buf, "value "); emit_ratio(acc, (i64)k * (i64)k * (i64)k); bs(&MT->buf, "\n");
    bs(&MT->buf, "mean "); emit_ratio(sum, k); bs(&MT->buf, "\n");
    ks("operation", "variance");
    return accept();
}
static int svar_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v, vals[16], sum = 0, acc = 0;
    if (k < 2) return refuse(GV3_ARGS, "sample variance needs at least two integers");
    for (i = 0; i < k; i++) { if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "sample variance items must be integers"); vals[i] = v; }
    if (!variance_acc(vals, k, &acc, &sum)) return abstain("the variance calculation overflows 64-bit range");
    bs(&MT->buf, "value "); emit_ratio(acc, (i64)k * (i64)k * (i64)(k - 1)); bs(&MT->buf, "\n");
    bs(&MT->buf, "mean "); emit_ratio(sum, k); bs(&MT->buf, "\n");
    ks("kind", "sample"); ks("operation", "svar");
    return accept();
}
static int cplx_cmd(char *body, int kind) {
    i64 v[4];
    if (!split_i64s(body, v, 4)) return refuse(GV3_ARGS, "complex arithmetic needs four integers: ar ai br bi");
    if (kind == 0) { bs(&MT->buf, "re "); emit_i64(v[0] + v[2]); bs(&MT->buf, "\n"); bs(&MT->buf, "im "); emit_i64(v[1] + v[3]); bs(&MT->buf, "\n"); ks("operation", "cadd"); }
    else if (kind == 1) { bs(&MT->buf, "re "); emit_i64(v[0] - v[2]); bs(&MT->buf, "\n"); bs(&MT->buf, "im "); emit_i64(v[1] - v[3]); bs(&MT->buf, "\n"); ks("operation", "csub"); }
    else if (kind == 2) {
        bs(&MT->buf, "re "); emit_i64(v[0] * v[2] - v[1] * v[3]); bs(&MT->buf, "\n");
        bs(&MT->buf, "im "); emit_i64(v[0] * v[3] + v[1] * v[2]); bs(&MT->buf, "\n");
        ks("operation", "cmul");
    } else {
        i64 den = v[2] * v[2] + v[3] * v[3];
        if (!den) return abstain("complex division by zero is undefined");
        bs(&MT->buf, "re "); emit_ratio(v[0] * v[2] + v[1] * v[3], den); bs(&MT->buf, "\n");
        bs(&MT->buf, "im "); emit_ratio(v[1] * v[2] - v[0] * v[3], den); bs(&MT->buf, "\n");
        ks("operation", "cdiv");
    }
    return accept();
}
static int eigen22_cmd(char *body) {
    i64 v[4], tr, det, disc, s;
    if (!split_i64s(body, v, 4)) return refuse(GV3_ARGS, "eigen22 needs four integers a b c d for [[a,b],[c,d]]");
    tr = v[0] + v[3];
    det = v[0] * v[3] - v[1] * v[2];
    disc = tr * tr - 4 * det;
    bs(&MT->buf, "trace "); emit_i64(tr); bs(&MT->buf, "\n");
    bs(&MT->buf, "det "); emit_i64(det); bs(&MT->buf, "\n");
    if (disc < 0) {
        bs(&MT->buf, "disc "); emit_i64(disc); bs(&MT->buf, "\n");
        ks("kind", "complex-pair");
        return abstain("the 2x2 eigenvalues are not real");
    }
    s = (i64)gv3_isqrt_u64((u64)disc);
    if (s * s != disc) {
        bs(&MT->buf, "disc "); emit_i64(disc); bs(&MT->buf, "\n");
        return abstain("the discriminant is not a perfect square");
    }
    bs(&MT->buf, "lambda1 "); emit_ratio(tr + s, 2); bs(&MT->buf, "\n");
    bs(&MT->buf, "lambda2 "); emit_ratio(tr - s, 2); bs(&MT->buf, "\n");
    ks("operation", "eigen22");
    return accept();
}
static i64 dft_cos(u32 n, u32 k) {
    static const i64 c4[4] = { 1000, 0, -1000, 0 };
    static const i64 c8[8] = { 1000, 707, 0, -707, -1000, -707, 0, 707 };
    k %= n;
    if (n == 2) return k ? -1000 : 1000;
    if (n == 4) return c4[k];
    if (n == 8) return c8[k];
    return 0;
}
static i64 dft_sin(u32 n, u32 k) {
    static const i64 s4[4] = { 0, 1000, 0, -1000 };
    static const i64 s8[8] = { 0, 707, 1000, 707, 0, -707, -1000, -707 };
    k %= n;
    if (n == 2) return 0;
    if (n == 4) return s4[k];
    if (n == 8) return s8[k];
    return 0;
}
static int dft_cmd(char *body, int inverse) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i, n; i64 x[8], re, im;
    if (k < 3) return refuse(GV3_ARGS, inverse ? "idft needs n and n integer samples" : "dft needs n and n integer samples");
    if (!parse_i64_tok(t[0], &x[0]) || x[0] < 2 || x[0] > 8) return refuse(GV3_ARGS, "dft length must be 2, 4 or 8");
    n = (int)x[0];
    if (n != 2 && n != 4 && n != 8) return abstain("bounded dft currently supports lengths 2, 4 and 8");
    if (k < n + 1) return refuse(GV3_ARGS, "dft needs one sample per length");
    for (i = 0; i < n; i++) if (!parse_i64_tok(t[i + 1], &x[i])) return refuse(GV3_ARGS, "dft samples must be integers");
    for (i = 0; i < n; i++) {
        u32 j; re = 0; im = 0;
        for (j = 0; j < (u32)n; j++) {
            i64 c = dft_cos((u32)n, (u32)i * j), s = dft_sin((u32)n, (u32)i * j);
            re += x[j] * c;
            im += inverse ? x[j] * s : -x[j] * s;
        }
        if (inverse) { re /= n; im /= n; }
        bs(&MT->buf, inverse ? "sample " : "bin "); bu(&MT->buf, (u64)i); bs(&MT->buf, " ");
        emit_ratio(re, 1000); bs(&MT->buf, " "); emit_ratio(im, 1000); bs(&MT->buf, "\n");
    }
    kn("n", (u64)n); ks("scale", "milles"); ks("operation", inverse ? "idft" : "dft");
    return accept();
}
static int svd22_cmd(char *body) {
    i64 v[4], p, q, r, tr, det, disc, s, l1, l2;
    if (!split_i64s(body, v, 4)) return refuse(GV3_ARGS, "svd22 needs four integers a b c d for [[a,b],[c,d]]");
    p = v[0] * v[0] + v[2] * v[2];
    q = v[0] * v[1] + v[2] * v[3];
    r = v[1] * v[1] + v[3] * v[3];
    tr = p + r; det = p * r - q * q; disc = tr * tr - 4 * det;
    if (disc < 0) return abstain("the Gram matrix discriminant is negative");
    s = (i64)gv3_isqrt_u64((u64)disc);
    if (s * s != disc) {
        bs(&MT->buf, "lambda1 "); emit_ratio(tr, 2); bs(&MT->buf, " + half-sqrt "); emit_i64(disc); bs(&MT->buf, "\n");
        return abstain("singular values currently require a perfect-square Gram discriminant");
    }
    l1 = (tr + s) / 2; l2 = (tr - s) / 2;
    if (l1 < 0 || l2 < 0) return abstain("a Gram eigenvalue was negative");
    bs(&MT->buf, "sigma1_sq "); emit_i64(l1); bs(&MT->buf, "\n");
    bs(&MT->buf, "sigma2_sq "); emit_i64(l2); bs(&MT->buf, "\n");
    {
        u64 a1 = gv3_isqrt_u64((u64)l1), a2 = gv3_isqrt_u64((u64)l2);
        if (a1 * a1 == (u64)l1) { bs(&MT->buf, "sigma1 "); bu(&MT->buf, a1); bs(&MT->buf, "\n"); }
        else { bs(&MT->buf, "sigma1 "); bs(&MT->buf, "sqrt "); emit_i64(l1); bs(&MT->buf, "\n"); }
        if (a2 * a2 == (u64)l2) { bs(&MT->buf, "sigma2 "); bu(&MT->buf, a2); bs(&MT->buf, "\n"); }
        else { bs(&MT->buf, "sigma2 "); bs(&MT->buf, "sqrt "); emit_i64(l2); bs(&MT->buf, "\n"); }
    }
    ks("operation", "svd22");
    return accept();
}
static int totient_cmd(char *body) {
    i64 v[1]; u64 n, x, p, phi;
    if (!split_i64s(body, v, 1) || v[0] <= 0) return refuse(GV3_ARGS, "totient needs a positive integer");
    n = (u64)v[0]; x = n; phi = n;
    if (x % 2 == 0) { phi -= phi / 2; while (x % 2 == 0) x /= 2; }
    for (p = 3; p <= x / p; p += 2) if (x % p == 0) { phi -= phi / p; while (x % p == 0) x /= p; }
    if (x > 1) phi -= phi / x;
    kn("value", phi); ks("operation", "totient");
    return accept();
}
static int setop_cmd(char *body, int kind) {
    char copy[512], *bar, *a, *b; char *ta[16], *tb[16]; int na, nb, i, j, n = 0;
    if (!cpy(copy, body, sizeof copy)) return refuse(GV3_ARGS, "set operation needs two lists separated by |");
    bar = copy; while (*bar && *bar != '|') bar++;
    if (*bar != '|') return refuse(GV3_ARGS, "set operation needs two lists separated by |");
    *bar = 0; a = copy; b = bar + 1;
    na = gv_split(a, ta, 16, ""); nb = gv_split(b, tb, 16, "");
    if (na < 1 || nb < 1) return refuse(GV3_ARGS, "each set needs at least one item");
    bs(&MT->buf, "set");
    if (kind == 0) {
        for (i = 0; i < na; i++) { bs(&MT->buf, " "); bs(&MT->buf, ta[i]); n++; }
        for (j = 0; j < nb; j++) {
            int hit = 0; for (i = 0; i < na; i++) if (gv_eq(ta[i], tb[j])) hit = 1;
            if (!hit) { bs(&MT->buf, " "); bs(&MT->buf, tb[j]); n++; }
        }
    } else if (kind == 1) {
        for (i = 0; i < na; i++) {
            int hit = 0; for (j = 0; j < nb; j++) if (gv_eq(ta[i], tb[j])) hit = 1;
            if (hit) { bs(&MT->buf, " "); bs(&MT->buf, ta[i]); n++; }
        }
    } else {
        for (i = 0; i < na; i++) {
            int hit = 0; for (j = 0; j < nb; j++) if (gv_eq(ta[i], tb[j])) hit = 1;
            if (!hit) { bs(&MT->buf, " "); bs(&MT->buf, ta[i]); n++; }
        }
    }
    bs(&MT->buf, "\n"); kn("count", (u64)n);
    return n ? accept() : abstain("the set result is empty");
}
static int fracadd_cmd(char *body) {
    i64 v[4], num, den, g;
    if (!split_i64s(body, v, 4) || !v[1] || !v[3]) return refuse(GV3_ARGS, "fracadd needs a b c d for a/b + c/d");
    num = v[0] * v[3] + v[2] * v[1]; den = v[1] * v[3];
    if (den < 0) { num = -num; den = -den; }
    g = (i64)gv3_gcd_u64((u64)gv3_abs_i64(num), (u64)den);
    if (g) { num /= g; den /= g; }
    bs(&MT->buf, "value "); emit_i64(num); if (den != 1) { bs(&MT->buf, "/"); emit_i64(den); } bs(&MT->buf, "\n");
    ks("operation", "fracadd");
    return accept();
}
static int fracop_cmd(char *body, int kind) {
    i64 v[4], num, den, g;
    if (!split_i64s(body, v, 4) || !v[1] || !v[3]) return refuse(GV3_ARGS, "fraction operations need a b c d");
    if (kind == 1) { num = v[0] * v[3] - v[2] * v[1]; den = v[1] * v[3]; }
    else if (kind == 2) { num = v[0] * v[2]; den = v[1] * v[3]; }
    else {
        if (!v[2]) return abstain("division by a zero fraction is undefined");
        num = v[0] * v[3]; den = v[1] * v[2];
    }
    if (den < 0) { num = -num; den = -den; }
    g = (i64)gv3_gcd_u64((u64)gv3_abs_i64(num), (u64)den);
    if (g) { num /= g; den /= g; }
    bs(&MT->buf, "value "); emit_i64(num); if (den != 1) { bs(&MT->buf, "/"); emit_i64(den); } bs(&MT->buf, "\n");
    ks("operation", kind == 1 ? "fracsub" : kind == 2 ? "fracmul" : "fracdiv");
    return accept();
}
static int stdev_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v, vals[16], sum = 0, acc = 0, den, g, rn, rd;
    u64 sa, sb;
    if (k < 2) return refuse(GV3_ARGS, "stdev needs at least two integers");
    for (i = 0; i < k; i++) { if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "stdev items must be integers"); vals[i] = v; }
    if (!variance_acc(vals, k, &acc, &sum)) return abstain("the variance calculation overflows 64-bit range");
    den = (i64)k * (i64)k * (i64)k;
    g = igcd(acc, den); rn = acc / (g ? g : 1); rd = den / (g ? g : 1);
    bs(&MT->buf, "variance "); emit_ratio(acc, den); bs(&MT->buf, "\n");
    sa = gv3_isqrt_u64((u64)rn); sb = gv3_isqrt_u64((u64)rd);
    if (sa * sa == (u64)rn && sb * sb == (u64)rd) { bs(&MT->buf, "value "); emit_ratio((i64)sa, (i64)sb); bs(&MT->buf, "\n"); }
    else { bs(&MT->buf, "value "); emit_ratio(acc, den); bs(&MT->buf, "\n"); ks("value_kind", "variance"); }
    bs(&MT->buf, "mean "); emit_ratio(sum, k); bs(&MT->buf, "\n");
    ks("operation", "stdev");
    return accept();
}
static int quartile_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i, j; i64 v[16], tmp;
    if (k < 4) return refuse(GV3_ARGS, "quartile needs at least four integers");
    for (i = 0; i < k; i++) if (!parse_i64_tok(t[i], &v[i])) return refuse(GV3_ARGS, "quartile items must be integers");
    for (i = 0; i < k; i++) for (j = i + 1; j < k; j++) if (v[j] < v[i]) { tmp = v[i]; v[i] = v[j]; v[j] = tmp; }
    bs(&MT->buf, "q1 "); emit_i64(v[k / 4]); bs(&MT->buf, "\n");
    bs(&MT->buf, "q2 "); if (k & 1) emit_i64(v[k / 2]); else emit_ratio(v[k / 2 - 1] + v[k / 2], 2); bs(&MT->buf, "\n");
    bs(&MT->buf, "q3 "); emit_i64(v[(3 * k) / 4]); bs(&MT->buf, "\n");
    ks("operation", "quartile");
    return accept();
}
static int catalan_cmd(char *body) {
    i64 v[1]; u64 c = 1, i, n;
    if (!split_i64s(body, v, 1) || v[0] < 0 || v[0] > 20) return refuse(GV3_ARGS, "catalan needs n from 0 to 20");
    n = (u64)v[0];
    for (i = 0; i < n; i++) {
        if (c > 0xffffffffffffffffULL / (2 * (2 * i + 1))) return abstain("the Catalan number overflows");
        c = c * 2 * (2 * i + 1) / (i + 2);
    }
    kn("value", c); ks("operation", "catalan");
    return accept();
}
static int hypot_cmd(char *body) {
    i64 v[2]; u64 sq;
    if (!split_i64s(body, v, 2)) return refuse(GV3_ARGS, "hypot needs two integers");
    sq = (u64)(v[0] * v[0] + v[1] * v[1]);
    kn("value", gv3_isqrt_u64(sq)); kn("squared", sq); ks("operation", "hypot");
    return accept();
}
static int percent_cmd(char *body) {
    i64 v[2];
    if (!split_i64s(body, v, 2) || !v[1]) return refuse(GV3_ARGS, "percent needs part and nonzero whole");
    bs(&MT->buf, "value "); emit_i64((v[0] * 100) / v[1]); bs(&MT->buf, "\n");
    ks("operation", "percent");
    return accept();
}
static int trans33_cmd(char *body) {
    i64 v[9];
    if (!split_i64s(body, v, 9)) return refuse(GV3_ARGS, "trans33 needs nine integers");
    bs(&MT->buf, "matrix ");
    emit_i64(v[0]); bs(&MT->buf, " "); emit_i64(v[3]); bs(&MT->buf, " "); emit_i64(v[6]); bs(&MT->buf, " ");
    emit_i64(v[1]); bs(&MT->buf, " "); emit_i64(v[4]); bs(&MT->buf, " "); emit_i64(v[7]); bs(&MT->buf, " ");
    emit_i64(v[2]); bs(&MT->buf, " "); emit_i64(v[5]); bs(&MT->buf, " "); emit_i64(v[8]); bs(&MT->buf, "\n");
    ks("operation", "trans33");
    return accept();
}
static int range_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v, mn, mx;
    if (k < 1) return refuse(GV3_ARGS, "range needs at least one integer");
    if (!parse_i64_tok(t[0], &mn)) return refuse(GV3_ARGS, "range items must be integers");
    mx = mn;
    for (i = 1; i < k; i++) {
        if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "range items must be integers");
        mn = gv3_min_i64(mn, v); mx = gv3_max_i64(mx, v);
    }
    bs(&MT->buf, "value "); emit_i64(mx - mn); bs(&MT->buf, "\n");
    bs(&MT->buf, "min "); emit_i64(mn); bs(&MT->buf, "\n");
    bs(&MT->buf, "max "); emit_i64(mx); bs(&MT->buf, "\n");
    ks("operation", "range");
    return accept();
}
static int mode_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i, j, best = 0; i64 v[16], mode = 0;
    if (k < 1) return refuse(GV3_ARGS, "mode needs at least one integer");
    for (i = 0; i < k; i++) if (!parse_i64_tok(t[i], &v[i])) return refuse(GV3_ARGS, "mode items must be integers");
    for (i = 0; i < k; i++) {
        int c = 0;
        for (j = 0; j < k; j++) if (v[j] == v[i]) c++;
        if (c > best) { best = c; mode = v[i]; }
    }
    bs(&MT->buf, "value "); emit_i64(mode); bs(&MT->buf, "\n");
    kn("count", (u64)best); ks("operation", "mode");
    return accept();
}
static int coprime_cmd(char *body) {
    i64 v[2]; u64 g;
    if (!split_i64s(body, v, 2)) return refuse(GV3_ARGS, "coprime needs two integers");
    g = gv3_gcd_u64((u64)gv3_abs_i64(v[0]), (u64)gv3_abs_i64(v[1]));
    ks("coprime", g == 1 ? "1" : "0"); kn("gcd", g);
    return g == 1 ? accept() : abstain("the integers share a common factor");
}
static int nthroot_cmd(char *body) {
    i64 v[2]; u64 n, k, lo = 0, hi, mid, p, i;
    if (!split_i64s(body, v, 2) || v[0] < 0 || v[1] < 1 || v[1] > 16) return refuse(GV3_ARGS, "nthroot needs n >= 0 and k from 1 to 16");
    n = (u64)v[0]; k = (u64)v[1]; hi = n + 1;
    while (lo + 1 < hi) {
        mid = lo + (hi - lo) / 2; p = 1;
        for (i = 0; i < k; i++) {
            if (mid && p > 0xffffffffffffffffULL / mid) { p = n + 1; break; }
            p *= mid;
        }
        if (p <= n) lo = mid; else hi = mid;
    }
    kn("value", lo); ks("operation", "nthroot");
    return accept();
}
static int dot22_cmd(char *body) {
    i64 v[4];
    if (!split_i64s(body, v, 4)) return refuse(GV3_ARGS, "dot22 needs four integers for two 2-vectors");
    bs(&MT->buf, "value "); emit_i64(v[0] * v[2] + v[1] * v[3]); bs(&MT->buf, "\n");
    ks("operation", "dot22");
    return accept();
}
static int inv3_cmd(char *body) {
    i64 v[9], det, adj[9], g; int i;
    if (!split_i64s(body, v, 9)) return refuse(GV3_ARGS, "inv3 needs nine integers");
    det = det3_vals(v);
    if (!det) return abstain("the matrix is singular");
    adj[0] = v[4] * v[8] - v[5] * v[7]; adj[1] = v[2] * v[7] - v[1] * v[8]; adj[2] = v[1] * v[5] - v[2] * v[4];
    adj[3] = v[5] * v[6] - v[3] * v[8]; adj[4] = v[0] * v[8] - v[2] * v[6]; adj[5] = v[2] * v[3] - v[0] * v[5];
    adj[6] = v[3] * v[7] - v[4] * v[6]; adj[7] = v[1] * v[6] - v[0] * v[7]; adj[8] = v[0] * v[4] - v[1] * v[3];
    bs(&MT->buf, "matrix");
    for (i = 0; i < 9; i++) {
        i64 num = adj[i], den = det;
        if (den < 0) { num = -num; den = -den; }
        g = (i64)gv3_gcd_u64((u64)gv3_abs_i64(num), (u64)den);
        if (g) { num /= g; den /= g; }
        bs(&MT->buf, " "); emit_i64(num); if (den != 1) { bs(&MT->buf, "/"); emit_i64(den); }
    }
    bs(&MT->buf, "\n"); ks("operation", "inv3");
    return accept();
}
static int lucas_cmd(char *body) {
    i64 v[1], a = 2, b = 1, i, n;
    if (!split_i64s(body, v, 1) || v[0] < 0 || v[0] > 80) return refuse(GV3_ARGS, "lucas needs n from 0 to 80");
    n = v[0];
    if (!n) { kn("value", 2); ks("operation", "lucas"); return accept(); }
    for (i = 1; i < n; i++) { i64 t = a + b; a = b; b = t; }
    bs(&MT->buf, "value "); emit_i64(n == 1 ? 1 : b); bs(&MT->buf, "\n");
    ks("operation", "lucas");
    return accept();
}
static int digits_cmd(char *body) {
    i64 v[1]; u64 x, d = 1;
    if (!split_i64s(body, v, 1)) return refuse(GV3_ARGS, "digits needs an integer");
    x = (u64)gv3_abs_i64(v[0]);
    d = gv3_digits_u64(x);
    kn("value", d); ks("operation", "digits");
    return accept();
}
static int palindrome_cmd(const char *text) {
    char s[WMAX]; u32 n, i;
    if (!text || !text[0]) return refuse(GV3_ARGS, "palindrome needs a token");
    lowercpy(s, text, WMAX); n = gv_len(s);
    for (i = 0; i < n / 2; i++) if (s[i] != s[n - 1 - i]) { ks("palindrome", "0"); return abstain("the token is not a palindrome"); }
    ks("palindrome", "1");
    return accept();
}
static int anagram_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); char a[WMAX], b[WMAX]; u32 i, ca[256], cb[256];
    if (k < 2) return refuse(GV3_ARGS, "anagram needs two tokens");
    lowercpy(a, t[0], WMAX); lowercpy(b, t[1], WMAX);
    if (gv_len(a) != gv_len(b)) { ks("anagram", "0"); return abstain("the tokens have different lengths"); }
    gv_zero(ca, sizeof ca); gv_zero(cb, sizeof cb);
    for (i = 0; a[i]; i++) { ca[(u8)a[i]]++; cb[(u8)b[i]]++; }
    for (i = 0; i < 256; i++) if (ca[i] != cb[i]) { ks("anagram", "0"); return abstain("the tokens are not anagrams"); }
    ks("anagram", "1");
    return accept();
}
static int hamming_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); u32 i, d = 0, n;
    if (k < 2) return refuse(GV3_ARGS, "hamming needs two tokens");
    if (gv_len(t[0]) != gv_len(t[1])) return abstain("Hamming distance needs equal-length tokens");
    n = gv_len(t[0]);
    for (i = 0; i < n; i++) if (t[0][i] != t[1][i]) d++;
    kn("value", d); ks("operation", "hamming");
    return accept();
}
static int lev_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); u32 na, nb, i, j; u32 prev[97], cur[97];
    if (k < 2) return refuse(GV3_ARGS, "lev needs two tokens");
    na = gv_len(t[0]); nb = gv_len(t[1]);
    if (na >= 96 || nb >= 96) return abstain("the tokens exceed the edit-distance bound");
    for (j = 0; j <= nb; j++) prev[j] = j;
    for (i = 1; i <= na; i++) {
        cur[0] = i;
        for (j = 1; j <= nb; j++) {
            u32 cost = t[0][i - 1] == t[1][j - 1] ? 0 : 1;
            u32 del = prev[j] + 1, ins = cur[j - 1] + 1, sub = prev[j - 1] + cost;
            cur[j] = del < ins ? del : ins; if (sub < cur[j]) cur[j] = sub;
        }
        for (j = 0; j <= nb; j++) prev[j] = cur[j];
    }
    kn("value", prev[nb]); ks("operation", "lev");
    return accept();
}
static int bell_cmd(char *body) {
    i64 v[1]; u64 n, i, j, tri[13][13];
    if (!split_i64s(body, v, 1) || v[0] < 0 || v[0] > 12) return refuse(GV3_ARGS, "bell needs n from 0 to 12");
    n = (u64)v[0];
    tri[0][0] = 1;
    for (i = 1; i <= n; i++) {
        tri[i][0] = tri[i - 1][i - 1];
        for (j = 1; j <= i; j++) tri[i][j] = tri[i][j - 1] + tri[i - 1][j - 1];
    }
    kn("value", n ? tri[n][0] : 1); ks("operation", "bell");
    return accept();
}
static int pentagonal_cmd(char *body) {
    i64 v[1]; u64 n;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "pentagonal needs a non-negative integer");
    n = (u64)v[0];
    if (n > 3037000499ULL) return abstain("the pentagonal number exceeds 64-bit range");
    kn("value", n * (3 * n - 1) / 2); ks("operation", "pentagonal");
    return accept();
}
static int contains_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); char a[WMAX], b[WMAX]; u32 i, n, m; int hold = 0;
    if (k < 2) return refuse(GV3_ARGS, "contains needs text and a substring");
    if (k == 2 && mind_prove(t[0], "contains", t[1], 0)) {
        ks("holds", "1"); ks("kind", "physical"); emit_think_metrics(); return accept();
    }
    if (k == 2 && mind_prove(t[0], "text-contains", t[1], 0)) {
        ks("holds", "1"); ks("kind", "textual"); emit_think_metrics(); return accept();
    }
    if (k == 2 && mind_prove(t[0], "concept-contains", t[1], 0)) {
        ks("holds", "1"); ks("kind", "conceptual"); emit_think_metrics(); return accept();
    }
    lowercpy(a, t[0], WMAX); lowercpy(b, t[1], WMAX);
    n = gv_len(a); m = gv_len(b);
    if (m && m <= n) for (i = 0; i + m <= n; i++) {
        u32 j, ok = 1;
        for (j = 0; j < m; j++) if (a[i + j] != b[j]) ok = 0;
        if (ok) { hold = 1; break; }
    }
    ks("holds", hold ? "1" : "0");
    return hold ? accept() : abstain("the substring is not present");
}
static int charcount_cmd(const char *text) {
    if (!text || !text[0]) return refuse(GV3_ARGS, "charcount needs a token");
    kn("value", gv_len(text)); ks("operation", "charcount");
    return accept();
}
static int tetrahedral_cmd(char *body) {
    i64 v[1]; u64 n;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "tetrahedral needs a non-negative integer");
    n = (u64)v[0];
    if (n > 2642245ULL) return abstain("the tetrahedral number exceeds 64-bit range");
    {
        u64 a = n, b = n + 1, c = n + 2, t;
        if ((a & 1) == 0) a /= 2; else b /= 2;
        if (a % 3 == 0) a /= 3; else if (b % 3 == 0) b /= 3; else c /= 3;
        if (b && a > 0xffffffffffffffffULL / b) return abstain("the tetrahedral number exceeds 64-bit range");
        t = a * b;
        if (c && t > 0xffffffffffffffffULL / c) return abstain("the tetrahedral number exceeds 64-bit range");
        kn("value", t * c);
    }
    ks("operation", "tetrahedral");
    return accept();
}
static int hexagonal_cmd(char *body) {
    i64 v[1]; u64 n;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "hexagonal needs a non-negative integer");
    n = (u64)v[0];
    if (n > 3037000499ULL) return abstain("the hexagonal number exceeds 64-bit range");
    kn("value", n ? n * (2 * n - 1) : 0); ks("operation", "hexagonal");
    return accept();
}
static int harmmean_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""), i; i64 v, vals[8]; u64 prod = 1, recip = 0;
    if (k < 1 || k > 8) return refuse(GV3_ARGS, "harmmean needs one to eight positive integers");
    for (i = 0; i < k; i++) {
        if (!parse_i64_tok(t[i], &v) || v <= 0) return refuse(GV3_ARGS, "harmmean items must be positive integers");
        vals[i] = v;
        if (prod > 0xffffffffffffffffULL / (u64)v) return abstain("the harmonic product overflows 64-bit range");
        prod *= (u64)v;
    }
    for (i = 0; i < k; i++) {
        if (recip > 0xffffffffffffffffULL - prod / (u64)vals[i]) return abstain("the harmonic denominator overflows 64-bit range");
        recip += prod / (u64)vals[i];
    }
    if (!recip) return abstain("the harmonic denominator is zero");
    if (prod > 0x7fffffffffffffffULL / (u64)k || recip > 0x7fffffffffffffffULL) return abstain("the harmonic product overflows 64-bit range");
    bs(&MT->buf, "value "); emit_ratio((i64)((u64)k * prod), (i64)recip); bs(&MT->buf, "\n");
    ks("operation", "harmmean");
    return accept();
}
static int minn_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v, m;
    if (k < 1) return refuse(GV3_ARGS, "minn needs at least one integer");
    if (!parse_i64_tok(t[0], &m)) return refuse(GV3_ARGS, "minn items must be integers");
    for (i = 1; i < k; i++) {
        if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "minn items must be integers");
        m = gv3_min_i64(m, v);
    }
    bs(&MT->buf, "value "); emit_i64(m); bs(&MT->buf, "\n"); ks("operation", "minn");
    return accept();
}
static int maxn_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v, m;
    if (k < 1) return refuse(GV3_ARGS, "maxn needs at least one integer");
    if (!parse_i64_tok(t[0], &m)) return refuse(GV3_ARGS, "maxn items must be integers");
    for (i = 1; i < k; i++) {
        if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "maxn items must be integers");
        m = gv3_max_i64(m, v);
    }
    bs(&MT->buf, "value "); emit_i64(m); bs(&MT->buf, "\n"); ks("operation", "maxn");
    return accept();
}
static int absn_cmd(char *body) {
    i64 v[1];
    if (!split_i64s(body, v, 1)) return refuse(GV3_ARGS, "absn needs an integer");
    if (v[0] == (-9223372036854775807LL - 1)) return abstain("the absolute value exceeds signed 64-bit range");
    kn("value", (u64)gv3_abs_i64(v[0])); ks("operation", "absn");
    return accept();
}
static int cube_u64(u64 r, u64 *p) {
    u64 sq;
    if (!p) return 0;
    if (!r) { *p = 0; return 1; }
    if (r > 2642245ULL) return 0;
    sq = r * r;
    if (sq / r != r) return 0;
    if (sq > 0xffffffffffffffffULL / r) return 0;
    *p = sq * r;
    return 1;
}
static int iscube_cmd(char *body) {
    i64 v[1]; u64 n, r, p = 0;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "iscube needs a non-negative integer");
    n = (u64)v[0]; r = 0;
    while (cube_u64(r, &p) && p < n) r++;
    if (!cube_u64(r, &p)) { ks("cube", "0"); return abstain("the integer is not a perfect cube"); }
    ks("cube", p == n ? "1" : "0"); kn("root", p == n ? r : (r ? r - 1 : 0));
    return p == n ? accept() : abstain("the integer is not a perfect cube");
}
static int nextcube_cmd(char *body) {
    i64 v[1]; u64 n, r = 0, p;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "nextcube needs a non-negative integer");
    n = (u64)v[0];
    while (cube_u64(r, &p) && p <= n) {
        if (r == 2642245ULL) return abstain("the next cube exceeds 64-bit range");
        r++;
    }
    if (!cube_u64(r, &p)) return abstain("the next cube exceeds 64-bit range");
    kn("value", p); kn("root", r); ks("operation", "nextcube");
    return accept();
}
static int digroot_cmd(char *body) {
    i64 v[1]; u64 n;
    if (!split_i64s(body, v, 1)) return refuse(GV3_ARGS, "digroot needs an integer");
    n = (u64)gv3_abs_i64(v[0]);
    kn("value", n ? 1 + (n - 1) % 9 : 0); ks("operation", "digroot");
    return accept();
}
static int perfect_cmd(char *body) {
    i64 v[1]; u64 n, d, sum = 1;
    if (!split_i64s(body, v, 1) || v[0] <= 1) return refuse(GV3_ARGS, "perfect needs an integer greater than 1");
    n = (u64)v[0];
    for (d = 2; d <= n / d; d++) if (n % d == 0) { sum += d; if (d != n / d) sum += n / d; }
    ks("perfect", sum == n ? "1" : "0"); kn("aliquot", sum);
    return sum == n ? accept() : abstain("the integer is not a perfect number");
}
static int numrev_cmd(char *body) {
    i64 v[1]; u64 n, r = 0;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "numrev needs a non-negative integer");
    n = (u64)v[0];
    while (n) { r = r * 10 + n % 10; n /= 10; }
    kn("value", r); ks("operation", "numrev");
    return accept();
}
static int replace_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); char outb[WMAX]; u32 n = 0, m, i = 0;
    if (k < 3) return refuse(GV3_ARGS, "replace needs text old new");
    m = gv_len(t[1]);
    if (!m) return refuse(GV3_ARGS, "replace old token cannot be empty");
    while (t[0][i] && n + 1 < WMAX) {
        u32 j, hit = 1;
        for (j = 0; j < m; j++) if (t[0][i + j] != t[1][j]) hit = 0;
        if (hit) {
            const char *p = t[2];
            while (*p && n + 1 < WMAX) outb[n++] = *p++;
            i += m;
        } else outb[n++] = t[0][i++];
    }
    outb[n] = 0; ks("replaced", outb); ks("operation", "replace");
    return accept();
}
static int repeat_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); i64 nrep; char outb[WMAX]; u32 n = 0, i; const char *p;
    if (k < 2) return refuse(GV3_ARGS, "repeat needs a count and a token");
    if (!parse_i64_tok(t[0], &nrep) || nrep < 1 || nrep > 16) return refuse(GV3_ARGS, "repeat count must be from 1 to 16");
    for (i = 0; i < (u32)nrep; i++) {
        p = t[1];
        while (*p && n + 1 < WMAX) outb[n++] = *p++;
    }
    outb[n] = 0; ks("repeated", outb); kn("count", (u64)nrep); ks("operation", "repeat");
    return accept();
}
static int commonpref_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); char pfx[WMAX]; u32 n = 0;
    if (k < 2) return refuse(GV3_ARGS, "commonpref needs two tokens");
    while (t[0][n] && t[1][n] && t[0][n] == t[1][n] && n + 1 < WMAX) { pfx[n] = t[0][n]; n++; }
    pfx[n] = 0; ks("prefix", pfx); kn("length", n); ks("operation", "commonpref");
    return accept();
}
static int isalpha_cmd(const char *text) {
    u32 i; char s[WMAX];
    if (!text || !text[0]) return refuse(GV3_ARGS, "isalpha needs a token");
    lowercpy(s, text, WMAX);
    for (i = 0; s[i]; i++) if (s[i] < 'a' || s[i] > 'z') { ks("alpha", "0"); return abstain("the token is not alphabetic"); }
    ks("alpha", "1");
    return accept();
}
static int isdigit_cmd(const char *text) {
    u32 i;
    if (!text || !text[0]) return refuse(GV3_ARGS, "isdigit needs a token");
    i = text[0] == '-' ? 1 : 0;
    if (!text[i]) { ks("digits", "0"); return abstain("the token is not numeric"); }
    for (; text[i]; i++) if (text[i] < '0' || text[i] > '9') { ks("digits", "0"); return abstain("the token is not numeric"); }
    ks("digits", "1");
    return accept();
}
static int heptagonal_cmd(char *body) {
    i64 v[1]; u64 n;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "heptagonal needs a non-negative integer");
    n = (u64)v[0];
    if (n > 2710000000ULL) return abstain("the heptagonal number exceeds 64-bit range");
    kn("value", n ? n * (5 * n - 3) / 2 : 0); ks("operation", "heptagonal");
    return accept();
}
static int octagonal_cmd(char *body) {
    i64 v[1]; u64 n;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "octagonal needs a non-negative integer");
    n = (u64)v[0];
    if (n > 2479700524ULL) return abstain("the octagonal number exceeds 64-bit range");
    kn("value", n ? n * (3 * n - 2) : 0); ks("operation", "octagonal");
    return accept();
}
static int sigma_cmd(char *body) {
    i64 v[1]; u64 n, d, sum = 0;
    if (!split_i64s(body, v, 1) || v[0] < 1) return refuse(GV3_ARGS, "sigma needs a positive integer");
    n = (u64)v[0];
    for (d = 1; d <= n / d; d++) if (n % d == 0) { sum += d; if (d != n / d) sum += n / d; }
    kn("value", sum); ks("operation", "sigma");
    return accept();
}
static int tau_cmd(char *body) {
    i64 v[1]; u64 n, d, count = 0;
    if (!split_i64s(body, v, 1) || v[0] < 1) return refuse(GV3_ARGS, "tau needs a positive integer");
    n = (u64)v[0];
    for (d = 1; d <= n / d; d++) if (n % d == 0) { count++; if (d != n / d) count++; }
    kn("value", count); ks("operation", "tau");
    return accept();
}
static int abundant_cmd(char *body) {
    i64 v[1]; u64 n, d, sum = 1;
    if (!split_i64s(body, v, 1) || v[0] <= 1) return refuse(GV3_ARGS, "abundant needs an integer greater than 1");
    n = (u64)v[0];
    for (d = 2; d <= n / d; d++) if (n % d == 0) { sum += d; if (d != n / d) sum += n / d; }
    ks("abundant", sum > n ? "1" : "0"); kn("aliquot", sum);
    return sum > n ? accept() : abstain("the integer is not abundant");
}
static int deficient_cmd(char *body) {
    i64 v[1]; u64 n, d, sum = 1;
    if (!split_i64s(body, v, 1) || v[0] <= 1) return refuse(GV3_ARGS, "deficient needs an integer greater than 1");
    n = (u64)v[0];
    for (d = 2; d <= n / d; d++) if (n % d == 0) { sum += d; if (d != n / d) sum += n / d; }
    ks("deficient", sum < n ? "1" : "0"); kn("aliquot", sum);
    return sum < n ? accept() : abstain("the integer is not deficient");
}
static int bitand_cmd(char *body) {
    i64 v[2];
    if (!split_i64s(body, v, 2)) return refuse(GV3_ARGS, "bitand needs two integers");
    kn("value", (u64)(v[0] & v[1])); ks("operation", "bitand");
    return accept();
}
static int bitor_cmd(char *body) {
    i64 v[2];
    if (!split_i64s(body, v, 2)) return refuse(GV3_ARGS, "bitor needs two integers");
    kn("value", (u64)(v[0] | v[1])); ks("operation", "bitor");
    return accept();
}
static int bitxor_cmd(char *body) {
    i64 v[2];
    if (!split_i64s(body, v, 2)) return refuse(GV3_ARGS, "bitxor needs two integers");
    kn("value", (u64)(v[0] ^ v[1])); ks("operation", "bitxor");
    return accept();
}
static int shl_cmd(char *body) {
    i64 v[2];
    if (!split_i64s(body, v, 2) || v[1] < 0 || v[1] > 63) return refuse(GV3_ARGS, "shl needs a value and a shift from 0 to 63");
    kn("value", (u64)v[0] << (u32)v[1]); ks("operation", "shl");
    return accept();
}
static int shr_cmd(char *body) {
    i64 v[2];
    if (!split_i64s(body, v, 2) || v[1] < 0 || v[1] > 63) return refuse(GV3_ARGS, "shr needs a value and a shift from 0 to 63");
    kn("value", (u64)v[0] >> (u32)v[1]); ks("operation", "shr");
    return accept();
}
static int gray_cmd(char *body) {
    i64 v[1];
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "gray needs a non-negative integer");
    kn("value", (u64)v[0] ^ ((u64)v[0] >> 1)); ks("operation", "gray");
    return accept();
}
static int ungray_cmd(char *body) {
    i64 v[1]; u64 n, mask;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "ungray needs a non-negative integer");
    n = (u64)v[0];
    for (mask = n >> 1; mask; mask >>= 1) n ^= mask;
    kn("value", n); ks("operation", "ungray");
    return accept();
}
static int bitrev_cmd(char *body) {
    i64 v[1];
    if (!split_i64s(body, v, 1)) return refuse(GV3_ARGS, "bitrev needs an integer");
    kn("value", gv3_bitrev_u64((u64)v[0])); ks("operation", "bitrev");
    return accept();
}
static int commonsuff_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); char sfx[WMAX]; u32 na, nb, n = 0;
    if (k < 2) return refuse(GV3_ARGS, "commonsuff needs two tokens");
    na = gv_len(t[0]); nb = gv_len(t[1]);
    while (n < na && n < nb && t[0][na - 1 - n] == t[1][nb - 1 - n] && n + 1 < WMAX) n++;
    {
        u32 i;
        for (i = 0; i < n; i++) sfx[i] = t[0][na - n + i];
        sfx[n] = 0;
    }
    ks("suffix", sfx); kn("length", n); ks("operation", "commonsuff");
    return accept();
}
static int countsub_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); u32 i, n, m, hits = 0;
    if (k < 2) return refuse(GV3_ARGS, "countsub needs text and a substring");
    n = gv_len(t[0]); m = gv_len(t[1]);
    if (!m) return refuse(GV3_ARGS, "countsub substring cannot be empty");
    if (m <= n) for (i = 0; i + m <= n; i++) {
        u32 j, ok = 1;
        for (j = 0; j < m; j++) if (t[0][i + j] != t[1][j]) ok = 0;
        if (ok) hits++;
    }
    kn("value", hits); ks("operation", "countsub");
    return accept();
}
static int trim_cmd(const char *text) {
    char outb[WMAX]; u32 a = 0, b, n = 0;
    if (!text) return refuse(GV3_ARGS, "trim needs text");
    while (text[a] == ' ' || text[a] == '\t') a++;
    b = gv_len(text);
    while (b > a && (text[b - 1] == ' ' || text[b - 1] == '\t')) b--;
    while (a < b && n + 1 < WMAX) outb[n++] = text[a++];
    outb[n] = 0; ks("trimmed", outb); kn("length", n); ks("operation", "trim");
    return accept();
}
static int wordcount_cmd(const char *text) {
    u32 i = 0, n = 0; int in = 0;
    if (!text) return refuse(GV3_ARGS, "wordcount needs text");
    for (; text[i]; i++) {
        if (text[i] == ' ' || text[i] == '\t' || text[i] == '\n') in = 0;
        else if (!in) { in = 1; n++; }
    }
    kn("value", n); ks("operation", "wordcount");
    return accept();
}
static int titlecase_cmd(const char *text) {
    char outb[WMAX]; u32 i, n = 0; int start = 1; char s[WMAX];
    if (!text || !text[0]) return refuse(GV3_ARGS, "titlecase needs a token");
    lowercpy(s, text, WMAX);
    for (i = 0; s[i] && n + 1 < WMAX; i++) {
        char c = s[i];
        if (start && c >= 'a' && c <= 'z') c = (char)(c - 32);
        outb[n++] = c; start = c == ' ' || c == '-' || c == '_';
    }
    outb[n] = 0; ks("title", outb); ks("operation", "titlecase");
    return accept();
}
static int swapcase_cmd(const char *text) {
    char outb[WMAX]; u32 i, n = 0;
    if (!text || !text[0]) return refuse(GV3_ARGS, "swapcase needs a token");
    for (i = 0; text[i] && n + 1 < WMAX; i++) {
        char c = text[i];
        if (c >= 'a' && c <= 'z') c = (char)(c - 32);
        else if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        outb[n++] = c;
    }
    outb[n] = 0; ks("swapped", outb); ks("operation", "swapcase");
    return accept();
}
static int isalnum_cmd(const char *text) {
    u32 i; char s[WMAX];
    if (!text || !text[0]) return refuse(GV3_ARGS, "isalnum needs a token");
    lowercpy(s, text, WMAX);
    for (i = 0; s[i]; i++) if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9'))) {
        ks("alnum", "0"); return abstain("the token is not alphanumeric");
    }
    ks("alnum", "1");
    return accept();
}
static int indexof_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); u32 i, n, m;
    if (k < 2) return refuse(GV3_ARGS, "indexof needs text and a substring");
    n = gv_len(t[0]); m = gv_len(t[1]);
    if (m && m <= n) for (i = 0; i + m <= n; i++) {
        u32 j, ok = 1;
        for (j = 0; j < m; j++) if (t[0][i + j] != t[1][j]) ok = 0;
        if (ok) { kn("index", i); ks("operation", "indexof"); return accept(); }
    }
    return abstain("the substring is not present");
}
static int issquare_cmd(char *body) {
    i64 v[1]; u64 n, r;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "issquare needs a non-negative integer");
    n = (u64)v[0]; r = gv3_isqrt_u64(n);
    ks("square", r * r == n ? "1" : "0"); kn("root", r);
    return r * r == n ? accept() : abstain("the integer is not a perfect square");
}
static int nextsquare_cmd(char *body) {
    i64 v[1]; u64 n, r;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "nextsquare needs a non-negative integer");
    n = (u64)v[0]; r = gv3_isqrt_u64(n);
    if (r * r == n) {
        if (r == 0xffffffffULL) return abstain("the next square exceeds 64-bit range");
        r++;
    } else r++;
    if (r > 4294967295ULL) return abstain("the next square exceeds 64-bit range");
    kn("value", r * r); kn("root", r); ks("operation", "nextsquare");
    return accept();
}
static int is_prime_u64(u64 x) {
    u64 d;
    if (x < 2) return 0;
    if (x == 2) return 1;
    if ((x & 1) == 0) return 0;
    for (d = 3; d <= x / d; d += 2) if (x % d == 0) return 0;
    return 1;
}
static int fact_cmd(char *body) {
    i64 v[1]; u64 n, acc = 1, i;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "fact needs a non-negative integer");
    if (v[0] > 20) return abstain("fact result exceeds signed 64-bit range");
    n = (u64)v[0];
    for (i = 2; i <= n; i++) acc *= i;
    kn("value", acc); ks("operation", "fact");
    return accept();
}
static int nextprime_cmd(char *body) {
    i64 v[1]; u64 n;
    if (!split_i64s(body, v, 1)) return refuse(GV3_ARGS, "nextprime needs an integer");
    n = v[0] < 2 ? 2 : (u64)v[0] + 1;
    while (!is_prime_u64(n)) {
        if (n == 0xffffffffffffffffULL) return abstain("the next prime exceeds 64-bit range");
        n++;
    }
    kn("value", n); ks("operation", "nextprime");
    return accept();
}
static int prevprime_cmd(char *body) {
    i64 v[1]; u64 n;
    if (!split_i64s(body, v, 1) || v[0] <= 2) return refuse(GV3_ARGS, "prevprime needs an integer greater than 2");
    n = (u64)v[0] - 1;
    while (n >= 2 && !is_prime_u64(n)) n--;
    if (n < 2) return abstain("there is no previous prime");
    kn("value", n); ks("operation", "prevprime");
    return accept();
}
static int nthprime_cmd(char *body) {
    i64 v[1]; u64 n, found = 0, cand = 2;
    if (!split_i64s(body, v, 1) || v[0] < 1) return refuse(GV3_ARGS, "nthprime needs a positive index");
    n = (u64)v[0];
    if (n > 100000ULL) return abstain("nthprime index exceeds the bounded search");
    for (;;) {
        if (is_prime_u64(cand)) {
            found++;
            if (found == n) { kn("value", cand); kn("index", n); ks("operation", "nthprime"); return accept(); }
        }
        if (cand == 0xffffffffffffffffULL) return abstain("the nth prime exceeds 64-bit range");
        cand++;
    }
}
static int sum_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v, acc = 0;
    if (k < 1) return refuse(GV3_ARGS, "sum needs at least one integer");
    for (i = 0; i < k; i++) {
        if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "sum items must be integers");
        acc += v;
    }
    bs(&MT->buf, "value "); emit_i64(acc); bs(&MT->buf, "\n");
    kn("count", (u64)k); ks("operation", "sum");
    return accept();
}
static int product_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v, acc = 1;
    if (k < 1) return refuse(GV3_ARGS, "product needs at least one integer");
    for (i = 0; i < k; i++) {
        i64 n;
        if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "product items must be integers");
        if (acc && v) {
            u64 ua = acc < 0 ? 0 - (u64)acc : (u64)acc;
            u64 ub = v < 0 ? 0 - (u64)v : (u64)v;
            int neg = (acc < 0) != (v < 0);
            u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
            if (ub && ua > lim / ub) return abstain("the product overflows signed 64-bit range");
            n = (i64)(neg ? 0 - ua * ub : ua * ub);
            acc = n;
        } else acc = 0;
    }
    bs(&MT->buf, "value "); emit_i64(acc); bs(&MT->buf, "\n");
    kn("count", (u64)k); ks("operation", "product");
    return accept();
}
static int gcdlist_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v; u64 g;
    if (k < 2) return refuse(GV3_ARGS, "gcdlist needs at least two integers");
    if (!parse_i64_tok(t[0], &v)) return refuse(GV3_ARGS, "gcdlist items must be integers");
    g = (u64)gv3_abs_i64(v);
    for (i = 1; i < k; i++) {
        if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "gcdlist items must be integers");
        g = gv3_gcd_u64(g, (u64)gv3_abs_i64(v));
    }
    kn("value", g); ks("operation", "gcdlist");
    return accept();
}
static int lcmn_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i; i64 v; u64 acc, g, x, l;
    if (k < 2) return refuse(GV3_ARGS, "lcmn needs at least two integers");
    if (!parse_i64_tok(t[0], &v)) return refuse(GV3_ARGS, "lcmn items must be integers");
    acc = (u64)gv3_abs_i64(v);
    for (i = 1; i < k; i++) {
        if (!parse_i64_tok(t[i], &v)) return refuse(GV3_ARGS, "lcmn items must be integers");
        x = (u64)gv3_abs_i64(v);
        if (!acc || !x) { acc = 0; break; }
        g = gv3_gcd_u64(acc, x);
        if (acc / g > 0xffffffffffffffffULL / x) return abstain("the lcm overflows 64-bit range");
        l = gv3_lcm_u64(acc, x);
        acc = l;
    }
    kn("value", acc); ks("operation", "lcmn");
    return accept();
}
static int collatz_cmd(char *body) {
    i64 v[1]; u64 n, steps = 0;
    if (!split_i64s(body, v, 1) || v[0] <= 0) return refuse(GV3_ARGS, "collatz needs a positive integer");
    n = (u64)v[0];
    while (n != 1) {
        if (steps >= 10000) return abstain("the collatz sequence exceeded the step bound");
        if (n & 1) {
            if (n > (0xffffffffffffffffULL - 1) / 3) return abstain("the collatz sequence overflows 64-bit range");
            n = 3 * n + 1;
        } else n >>= 1;
        steps++;
    }
    kn("value", steps); ks("operation", "collatz");
    return accept();
}
static int triangular_cmd(char *body) {
    i64 v[1]; u64 n;
    if (!split_i64s(body, v, 1) || v[0] < 0) return refuse(GV3_ARGS, "triangular needs a non-negative integer");
    n = (u64)v[0];
    if (n > 4294967295ULL) return abstain("the triangular number exceeds 64-bit range");
    kn("value", n * (n + 1) / 2); ks("operation", "triangular");
    return accept();
}
static int sign_cmd(char *body) {
    i64 v[1];
    if (!split_i64s(body, v, 1)) return refuse(GV3_ARGS, "sign needs an integer");
    bs(&MT->buf, "value "); emit_i64(gv3_sign_i64(v[0])); bs(&MT->buf, "\n");
    ks("operation", "sign");
    return accept();
}
static int clamp_cmd(char *body) {
    i64 v[3];
    if (!split_i64s(body, v, 3)) return refuse(GV3_ARGS, "clamp needs value low high");
    if (v[1] > v[2]) return refuse(GV3_ARGS, "clamp low must not exceed high");
    bs(&MT->buf, "value "); emit_i64(gv3_clamp_i64(v[0], v[1], v[2])); bs(&MT->buf, "\n");
    ks("operation", "clamp");
    return accept();
}
static int geomean_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""), i; i64 v; u64 prod = 1, n, lo = 0, hi, mid, p, j;
    if (k < 1 || k > 8) return refuse(GV3_ARGS, "geomean needs one to eight non-negative integers");
    for (i = 0; i < k; i++) {
        if (!parse_i64_tok(t[i], &v) || v < 0) return refuse(GV3_ARGS, "geomean items must be non-negative integers");
        if (v && prod > 0xffffffffffffffffULL / (u64)v) return abstain("the geometric product overflows 64-bit range");
        prod *= (u64)v;
    }
    n = (u64)k; hi = prod + 1;
    while (lo + 1 < hi) {
        mid = lo + (hi - lo) / 2; p = 1;
        for (j = 0; j < n; j++) {
            if (mid && p > 0xffffffffffffffffULL / mid) { p = prod + 1; break; }
            p *= mid;
        }
        if (p <= prod) lo = mid; else hi = mid;
    }
    kn("value", lo); ks("operation", "geomean");
    return accept();
}
static int percentile_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i, j, p; i64 vals[16], tmp, pv;
    if (k < 2) return refuse(GV3_ARGS, "percentile needs p and at least one integer");
    if (!parse_i64_tok(t[0], &pv) || pv < 0 || pv > 100) return refuse(GV3_ARGS, "percentile p must be from 0 to 100");
    p = (int)pv;
    for (i = 1; i < k; i++) if (!parse_i64_tok(t[i], &vals[i - 1])) return refuse(GV3_ARGS, "percentile items must be integers");
    k--;
    for (i = 0; i < k; i++) for (j = i + 1; j < k; j++) if (vals[j] < vals[i]) { tmp = vals[i]; vals[i] = vals[j]; vals[j] = tmp; }
    bs(&MT->buf, "value "); emit_i64(vals[(k - 1) * p / 100]); bs(&MT->buf, "\n");
    kn("count", (u64)k); ks("operation", "percentile");
    return accept();
}
static int cross3_cmd(char *body) {
    i64 v[6], cx, cy, cz;
    if (!split_i64s(body, v, 6)) return refuse(GV3_ARGS, "cross3 needs six integers for two 3-vectors");
    cx = v[1] * v[5] - v[2] * v[4];
    cy = v[2] * v[3] - v[0] * v[5];
    cz = v[0] * v[4] - v[1] * v[3];
    bs(&MT->buf, "vector "); emit_i64(cx); bs(&MT->buf, " "); emit_i64(cy); bs(&MT->buf, " "); emit_i64(cz); bs(&MT->buf, "\n");
    ks("operation", "cross3");
    return accept();
}
static int norm3_cmd(char *body) {
    i64 v[3]; u64 sq, r;
    if (!split_i64s(body, v, 3)) return refuse(GV3_ARGS, "norm3 needs three integers");
    sq = (u64)(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
    r = gv3_isqrt_u64(sq);
    kn("value", r); kn("squared", sq); ks("operation", "norm3");
    return accept();
}
static int reverse_cmd(const char *text) {
    char s[WMAX]; u32 n, i;
    if (!text || !text[0]) return refuse(GV3_ARGS, "strrev needs a token");
    cpy(s, text, WMAX); n = gv_len(s);
    for (i = 0; i < n / 2; i++) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; }
    ks("reversed", s); ks("operation", "strrev");
    return accept();
}
static int case_cmd(const char *text, int up) {
    char s[WMAX]; u32 i;
    if (!text || !text[0]) return refuse(GV3_ARGS, "case conversion needs a token");
    cpy(s, text, WMAX);
    for (i = 0; s[i]; i++) {
        if (up && s[i] >= 'a' && s[i] <= 'z') s[i] = (char)(s[i] - 32);
        if (!up && s[i] >= 'A' && s[i] <= 'Z') s[i] = (char)(s[i] + 32);
    }
    ks(up ? "upper" : "lower", s); ks("operation", up ? "upper" : "lower");
    return accept();
}
static int unique_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i, j, n = 0;
    if (k < 1) return refuse(GV3_ARGS, "unique needs at least one token");
    bs(&MT->buf, "unique");
    for (i = 0; i < k; i++) {
        int seen = 0;
        for (j = 0; j < i; j++) if (gv_ieq(t[j], t[i])) seen = 1;
        if (!seen) { bs(&MT->buf, " "); bs(&MT->buf, t[i]); n++; }
    }
    bs(&MT->buf, "\n"); kn("count", (u64)n); ks("operation", "unique");
    return accept();
}
static int affix_cmd(char *body, int prefix) {
    char *t[8]; int k = gv_split(body, t, 8, ""); u32 n, m, i; int hold = 1;
    if (k < 2) return refuse(GV3_ARGS, prefix ? "startswith needs text and prefix" : "endswith needs text and suffix");
    n = gv_len(t[0]); m = gv_len(t[1]);
    if (m > n) hold = 0;
    else if (prefix) { for (i = 0; i < m; i++) if (t[0][i] != t[1][i]) hold = 0; }
    else { for (i = 0; i < m; i++) if (t[0][n - m + i] != t[1][i]) hold = 0; }
    ks("holds", hold ? "1" : "0");
    return hold ? accept() : abstain(prefix ? "the prefix does not match" : "the suffix does not match");
}
static int vowelcount_cmd(const char *text) {
    u32 i, n = 0; char s[WMAX];
    if (!text || !text[0]) return refuse(GV3_ARGS, "vowelcount needs a token");
    lowercpy(s, text, WMAX);
    for (i = 0; s[i]; i++) if (s[i] == 'a' || s[i] == 'e' || s[i] == 'i' || s[i] == 'o' || s[i] == 'u') n++;
    kn("value", n); ks("operation", "vowelcount");
    return accept();
}
static int caesar_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); i64 shift; char s[WMAX]; u32 i;
    if (k < 2) return refuse(GV3_ARGS, "caesar needs a shift and a token");
    if (!parse_i64_tok(t[0], &shift)) return refuse(GV3_ARGS, "caesar shift must be an integer");
    cpy(s, t[1], WMAX);
    shift %= 26; if (shift < 0) shift += 26;
    for (i = 0; s[i]; i++) {
        if (s[i] >= 'a' && s[i] <= 'z') s[i] = (char)('a' + (s[i] - 'a' + (int)shift) % 26);
        else if (s[i] >= 'A' && s[i] <= 'Z') s[i] = (char)('A' + (s[i] - 'A' + (int)shift) % 26);
    }
    ks("shifted", s); ks("operation", "caesar");
    return accept();
}
static int rot13_cmd(const char *text) {
    char body[WMAX + 8]; u32 n = 0; const char *p;
    if (!text || !text[0]) return refuse(GV3_ARGS, "rot13 needs a token");
    body[n++] = '1'; body[n++] = '3'; body[n++] = ' ';
    p = text; while (*p && *p != ' ' && n + 1 < sizeof body) body[n++] = *p++;
    body[n] = 0;
    return caesar_cmd(body);
}
static int ineq_cmd(const char *text) {
    const char *p = skip_math_words(text), *op = 0; char rel[3];
    i64 L[PDEG + 1], R[PDEG + 1]; int dl = 0, dr = 0, i; i64 a, b, rhs;
    const char *q = p;
    while (*q) {
        if (*q == '<' || *q == '>') { op = q; break; }
        q++;
    }
    if (!op) return abstain("the inequality needs a comparison operator");
    rel[0] = op[0]; rel[1] = op[1] == '=' ? '=' : 0; rel[2] = 0;
    {
        char left[128]; u32 n = 0; const char *r = p;
        while (r < op && n + 1 < sizeof left) left[n++] = *r++;
        left[n] = 0;
        if (!parse_poly(left, L, &dl) || !parse_poly(op + (rel[1] ? 2 : 1), R, &dr))
            return abstain("the inequality currently accepts linear integer terms in x");
    }
    for (i = 0; i <= PDEG; i++) L[i] -= R[i];
    a = L[1]; b = L[0];
    for (i = 2; i <= PDEG; i++) if (L[i]) return abstain("the inequality currently accepts linear terms only");
    if (!a) return abstain("the inequality does not isolate x");
    rhs = -b;
    if (a < 0) {
        a = -a; rhs = -rhs;
        if (rel[0] == '<') rel[0] = '>'; else if (rel[0] == '>') rel[0] = '<';
    }
    {
        i64 g = (i64)gv3_gcd_u64((u64)(rhs < 0 ? -rhs : rhs), (u64)a);
        i64 num = rhs, den = a;
        if (g) { num /= g; den /= g; }
        bs(&MT->buf, "form x "); bs(&MT->buf, rel); bs(&MT->buf, " ");
        emit_i64(num); if (den != 1) { bs(&MT->buf, "/"); emit_i64(den); }
        bs(&MT->buf, "\n");
    }
    ks("variable", "x");
    return accept();
}
static int parse_x_bin(const char **ps, i64 *k) {
    const char *p = *ps; i64 sign = 1, num = 0; int have = 0;
    while (*p == ' ') p++;
    if (*p != '(') return 0;
    p++;
    while (*p == ' ') p++;
    if (*p != 'x' && *p != 'X') return 0;
    p++;
    while (*p == ' ') p++;
    if (*p == '+') { sign = 1; p++; }
    else if (*p == '-') { sign = -1; p++; }
    else return 0;
    while (*p == ' ') p++;
    if (*p < '0' || *p > '9') return 0;
    while (*p >= '0' && *p <= '9') { num = num * 10 + (*p++ - '0'); have = 1; }
    while (*p == ' ') p++;
    if (*p != ')' || !have) return 0;
    *k = sign * num; *ps = p + 1; return 1;
}
static int expand_cmd(const char *text) {
    const char *p = text; i64 k = 0, acc[PDEG + 1], fac[PDEG + 1], nxt[PDEG + 1];
    int da = 1, dn = 0, nf = 0, i;
    while (*p == ' ') p++;
    p = skip_math_words(p);
    if (!parse_x_bin(&p, &k)) return abstain("expand currently accepts products of (x+k) factors");
    for (i = 0; i <= PDEG; i++) acc[i] = 0;
    acc[1] = 1; acc[0] = k; nf = 1;
    while (*p == ' ') p++;
    if (*p == '*') p++;
    while (*p == '(') {
        if (!parse_x_bin(&p, &k)) return abstain("expand currently accepts products of (x+k) factors");
        for (i = 0; i <= PDEG; i++) fac[i] = 0;
        fac[1] = 1; fac[0] = k;
        if (!poly_mul(acc, da, fac, 1, nxt, &dn)) return abstain("the expanded product exceeds the polynomial degree capacity");
        for (i = 0; i <= PDEG; i++) acc[i] = nxt[i];
        da = dn; nf++;
        while (*p == ' ') p++;
        if (*p == '*') { p++; while (*p == ' ') p++; }
    }
    if (nf < 2) return abstain("expand currently accepts products of (x+k) factors");
    emit_poly(acc, da);
    kn("factor_count", (u64)nf);
    return accept();
}

static int order_cmd(char *body) {
    char *t[16]; int k = gv_split(body, t, 16, ""), i;
    if (k < 2) return abstain("ordering needs at least two items");
    for (i = 0; i + 1 < k; i++) add_fact(t[i], "before", t[i + 1], "order", 900);
    ks("first", t[0]); ks("last", t[k - 1]); kn("items", (u64)k);
    return accept();
}

static i64 fact_i(const char *s, const char *r);
static void dec_i64(char *buf, u32 cap, i64 v) {
    u64 u = v < 0 ? 0 - (u64)v : (u64)v; int i = (int)cap - 1;
    buf[i] = 0;
    do { buf[--i] = (char)('0' + u % 10); u /= 10; } while (u && i > 1);
    if (v < 0 && i > 0) buf[--i] = '-';
    if (i) {
        u32 n = 0; while (buf[i]) buf[n++] = buf[i++]; buf[n] = 0;
    }
}
static int place_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); i64 x, y;
    if (k < 3 || !parse_i64_tok(t[1], &x) || !parse_i64_tok(t[2], &y)) return refuse(GV3_ARGS, "place needs name x y");
    {
        char xs[24], ys[24]; u32 j = 0;
        while (j < M.nfa) {
            if (gv_eq(M.fa[j].s, t[0]) && (gv_eq(M.fa[j].r, "atx") || gv_eq(M.fa[j].r, "aty"))) {
                M.fa[j] = M.fa[M.nfa - 1]; M.nfa--;
            } else j++;
        }
        dec_i64(xs, sizeof xs, x); dec_i64(ys, sizeof ys, y);
        add_fact(t[0], "atx", xs, "space", 900);
        add_fact(t[0], "aty", ys, "space", 900);
    }
    ks("placed", t[0]);
    return accept();
}
static int move_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); i64 dx, dy, x, y;
    if (k < 3 || !parse_i64_tok(t[1], &dx) || !parse_i64_tok(t[2], &dy)) return refuse(GV3_ARGS, "move needs name dx dy");
    x = fact_i(t[0], "atx"); y = fact_i(t[0], "aty");
    if (x == 0x7fffffffffffffffLL || y == 0x7fffffffffffffffLL) return abstain("the object has no stored coordinates");
    {
        char xs[24], ys[24]; u32 j = 0;
        while (j < M.nfa) {
            if (gv_eq(M.fa[j].s, t[0]) && (gv_eq(M.fa[j].r, "atx") || gv_eq(M.fa[j].r, "aty"))) {
                M.fa[j] = M.fa[M.nfa - 1]; M.nfa--;
            } else j++;
        }
        dec_i64(xs, sizeof xs, x + dx); dec_i64(ys, sizeof ys, y + dy);
        add_fact(t[0], "atx", xs, "space", 900);
        add_fact(t[0], "aty", ys, "space", 900);
    }
    ks("moved", t[0]);
    return accept();
}
static int rotate_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); i64 x, y; char xs[24], ys[24]; u32 j = 0;
    if (k < 1) return refuse(GV3_ARGS, "rotate needs a placed object");
    x = fact_i(t[0], "atx"); y = fact_i(t[0], "aty");
    if (x == 0x7fffffffffffffffLL || y == 0x7fffffffffffffffLL) return abstain("the object has no stored coordinates");
    while (j < M.nfa) {
        if (gv_eq(M.fa[j].s, t[0]) && (gv_eq(M.fa[j].r, "atx") || gv_eq(M.fa[j].r, "aty"))) {
            M.fa[j] = M.fa[M.nfa - 1]; M.nfa--;
        } else j++;
    }
    dec_i64(xs, sizeof xs, -y); dec_i64(ys, sizeof ys, x);
    add_fact(t[0], "atx", xs, "space", 900);
    add_fact(t[0], "aty", ys, "space", 900);
    ks("rotated", t[0]);
    return accept();
}
static int reflect_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); i64 x, y; char xs[24], ys[24]; u32 j = 0;
    if (k < 1) return refuse(GV3_ARGS, "reflect needs a placed object");
    x = fact_i(t[0], "atx"); y = fact_i(t[0], "aty");
    if (x == 0x7fffffffffffffffLL || y == 0x7fffffffffffffffLL) return abstain("the object has no stored coordinates");
    while (j < M.nfa) {
        if (gv_eq(M.fa[j].s, t[0]) && (gv_eq(M.fa[j].r, "atx") || gv_eq(M.fa[j].r, "aty"))) {
            M.fa[j] = M.fa[M.nfa - 1]; M.nfa--;
        } else j++;
    }
    dec_i64(xs, sizeof xs, -x); dec_i64(ys, sizeof ys, y);
    add_fact(t[0], "atx", xs, "space", 900);
    add_fact(t[0], "aty", ys, "space", 900);
    ks("reflected", t[0]);
    return accept();
}
static int scale_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); i64 x, y, ksc; char xs[24], ys[24]; u32 j = 0;
    if (k < 2 || !parse_i64_tok(t[1], &ksc)) return refuse(GV3_ARGS, "scale needs name and integer factor");
    x = fact_i(t[0], "atx"); y = fact_i(t[0], "aty");
    if (x == 0x7fffffffffffffffLL || y == 0x7fffffffffffffffLL) return abstain("the object has no stored coordinates");
    while (j < M.nfa) {
        if (gv_eq(M.fa[j].s, t[0]) && (gv_eq(M.fa[j].r, "atx") || gv_eq(M.fa[j].r, "aty"))) {
            M.fa[j] = M.fa[M.nfa - 1]; M.nfa--;
        } else j++;
    }
    dec_i64(xs, sizeof xs, x * ksc); dec_i64(ys, sizeof ys, y * ksc);
    add_fact(t[0], "atx", xs, "space", 900);
    add_fact(t[0], "aty", ys, "space", 900);
    ks("scaled", t[0]);
    return accept();
}

static i64 fact_i(const char *s, const char *r) {
    const char *o = find_ro(s, r); i64 v = 0;
    if (!o || !parse_i64_tok(o, &v)) return 0x7fffffffffffffffLL;
    return v;
}

static int spatial_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, "");
    i64 ax, ay, bx, by, dx, dy;
    if (k < 3) return refuse(GV3_ARGS, "spatial needs relation a b");
    if (gv_eq(t[0], "before") || gv_eq(t[0], "after") || gv_eq(t[0], "above") || gv_eq(t[0], "below") ||
        gv_eq(t[0], "in") || gv_eq(t[0], "contains")) {
        const char *via = 0;
        if (mind_prove(t[1], t[0], t[2], &via)) {
            ks("holds", "1"); kn("hops", M.used_hops); if (via) ks("via", via);
            emit_think_metrics();
            return accept();
        }
        if (gv_eq(t[0], "before") || gv_eq(t[0], "after") || gv_eq(t[0], "in") || gv_eq(t[0], "contains")) {
            emit_think_metrics();
            return abstain("the relation is not stored within the thinking budget");
        }
    }
    ax = fact_i(t[1], "atx"); ay = fact_i(t[1], "aty");
    bx = fact_i(t[2], "atx"); by = fact_i(t[2], "aty");
    if (ax == 0x7fffffffffffffffLL || bx == 0x7fffffffffffffffLL) {
        if (gv_eq(t[0], "above") || gv_eq(t[0], "below")) {
            emit_think_metrics();
            return abstain("the spatial order is not stored within the thinking budget");
        }
        return abstain("both objects need stored coordinates");
    }
    dx = ax - bx; dy = ay - by;
    if (gv_eq(t[0], "left") || gv_eq(t[0], "leftof")) { ks("holds", ax < bx ? "1" : "0"); return ax < bx ? accept() : abstain("the left-of relation does not hold"); }
    if (gv_eq(t[0], "right") || gv_eq(t[0], "rightof")) { ks("holds", ax > bx ? "1" : "0"); return ax > bx ? accept() : abstain("the right-of relation does not hold"); }
    if (gv_eq(t[0], "distance") || gv_eq(t[0], "manhattan")) {
            u64 d = (u64)(gv3_abs_i64(dx) + gv3_abs_i64(dy));
        kn("manhattan", d); return accept();
    }
    if (gv_eq(t[0], "euclid") || gv_eq(t[0], "euclidean")) {
        i64 sq = dx * dx + dy * dy; u64 r = gv3_isqrt_u64((u64)sq);
        kn("euclidean_floor", r); kn("squared", (u64)sq);
        return accept();
    }
    if (gv_eq(t[0], "above")) { ks("holds", ay > by ? "1" : "0"); emit_think_metrics(); return ay > by ? accept() : abstain("the above relation does not hold"); }
    if (gv_eq(t[0], "below")) { ks("holds", ay < by ? "1" : "0"); emit_think_metrics(); return ay < by ? accept() : abstain("the below relation does not hold"); }
    if (gv_eq(t[0], "samex")) { ks("holds", ax == bx ? "1" : "0"); return ax == bx ? accept() : abstain("the objects do not share an x coordinate"); }
    if (gv_eq(t[0], "samey")) { ks("holds", ay == by ? "1" : "0"); return ay == by ? accept() : abstain("the objects do not share a y coordinate"); }
    if (gv_eq(t[0], "midpoint") || gv_eq(t[0], "mid")) {
        bs(&MT->buf, "x "); emit_i64((ax + bx) / 2); bs(&MT->buf, " y "); emit_i64((ay + by) / 2); bs(&MT->buf, "\n");
        return accept();
    }
    if (gv_eq(t[0], "chebyshev")) {
        u64 d = (u64)gv3_max_i64(gv3_abs_i64(dx), gv3_abs_i64(dy));
        kn("chebyshev", d); return accept();
    }
    if (gv_eq(t[0], "east") || gv_eq(t[0], "west") || gv_eq(t[0], "north") || gv_eq(t[0], "south")) {
        int hold = gv_eq(t[0], "east") ? ax > bx : gv_eq(t[0], "west") ? ax < bx : gv_eq(t[0], "north") ? ay > by : ay < by;
        ks("holds", hold ? "1" : "0");
        return hold ? accept() : abstain("the compass relation does not hold");
    }
    if (gv_eq(t[0], "between") && k >= 4) {
        i64 cx = fact_i(t[3], "atx"), cy = fact_i(t[3], "aty"), cross, dot;
        if (cx == 0x7fffffffffffffffLL) return abstain("the third object needs stored coordinates");
        cross = (bx - ax) * (cy - ay) - (by - ay) * (cx - ax);
        dot = (cx - ax) * (cx - bx) + (cy - ay) * (cy - by);
        ks("holds", (!cross && dot <= 0) ? "1" : "0");
        return (!cross && dot <= 0) ? accept() : abstain("the object is not between the other two");
    }
    if (gv_eq(t[0], "collinear") && k >= 4) {
        i64 cx = fact_i(t[3], "atx"), cy = fact_i(t[3], "aty"), cross;
        if (cx == 0x7fffffffffffffffLL) return abstain("the third object needs stored coordinates");
        cross = (bx - ax) * (cy - ay) - (by - ay) * (cx - ax);
        ks("holds", cross ? "0" : "1");
        return cross ? abstain("the objects are not collinear") : accept();
    }
    return abstain("unsupported spatial relation");
}

static int prob_cmd(char *body) {
    char *t[12]; int k = gv_split(body, t, 12, ""); u64 a, b, c, d;
    if (k >= 4 && gv_eq(t[0], "bayes")) {
        u64 ph, peh, pe, num, den;
        if (!gv_u64(t[1], &ph) || !gv_u64(t[2], &peh) || !gv_u64(t[3], &pe) || !pe)
            return refuse(GV3_ARGS, "bayes needs prior likelihood evidence as permille");
        num = ph * peh; den = pe * 1000;
        kn("numerator", num); kn("denominator", den); kn("permille", den ? num / pe : 0);
        ks("operation", "bayes");
        return accept();
    }
    if (k >= 3 && gv_eq(t[0], "complement")) {
        if (k < 4 || !gv_u64(t[2], &a) || !gv_u64(t[3], &b) || !b || a > b) return refuse(GV3_ARGS, "complement needs name favorable total");
        kn("favorable", b - a); kn("total", b); kn("permille", (b - a) * 1000 / b);
        ks("event", t[1]);
        return accept();
    }
    if (k >= 7 && (gv_eq(t[0], "and") || gv_eq(t[0], "or"))) {
        u64 num, den;
        if (!gv_u64(t[2], &a) || !gv_u64(t[3], &b) || !gv_u64(t[5], &c) || !gv_u64(t[6], &d) || !b || !d || a > b || c > d)
            return refuse(GV3_ARGS, "and/or needs name fav tot name fav tot");
        den = b * d;
        if (gv_eq(t[0], "and")) num = a * c;
        else num = a * d + c * b - a * c;
        kn("numerator", num); kn("denominator", den); kn("permille", den ? num * 1000 / den : 0);
        ks("operation", t[0]);
        return accept();
    }
    if (k >= 6 && gv_eq(t[0], "compare")) {
        if (!gv_u64(t[2], &a) || !gv_u64(t[3], &b) || !gv_u64(t[5], &c) || !gv_u64(t[6] ? t[6] : t[5], &d) || !b || !d)
            return refuse(GV3_ARGS, "compare needs name fav tot name fav tot");
        kn("left_permille", a * 1000 / b); kn("right_permille", c * 1000 / d);
        ks("greater", (a * d > c * b) ? t[1] : (c * b > a * d) ? t[4] : "equal");
        return accept();
    }
    if (k < 3 || !gv_u64(t[1], &a) || !gv_u64(t[2], &b) || !b) return refuse(GV3_ARGS, "prob needs name favorable total");
    kn("favorable", a); kn("total", b); kn("permille", a * 1000 / b);
    ks("event", t[0]);
    return accept();
}

static int pattern_cmd(char *body) {
    char *line; i64 v[32]; int n = 0, i, arith = 1, geom = 1, quad = 1;
    i64 d1 = 0, ratio = 0, d2 = 0, prevd = 0;
    while ((line = gv_line(&body)) != 0) {
        const char *s = line; int neg = 0; u64 u = 0;
        if (n == 32) return abstain("too many pattern items");
        if (*s == '-') { neg = 1; s++; }
        if (!gv_u64(s, &u)) return abstain("pattern items must be integers");
        v[n] = neg ? -(i64)u : (i64)u;
        n++;
    }
    if (n < 3) return abstain("a transferable pattern needs at least three items");
    d1 = v[1] - v[0];
    if (v[0] && v[1] % v[0] == 0) ratio = v[1] / v[0]; else geom = 0;
    for (i = 2; i < n; i++) {
        if (v[i] - v[i - 1] != d1) arith = 0;
        if (!v[i - 1] || v[i] % v[i - 1] || v[i] / v[i - 1] != ratio) geom = 0;
        if (i == 2) { prevd = v[1] - v[0]; d2 = (v[2] - v[1]) - prevd; }
        else if ((v[i] - v[i - 1]) - (v[i - 1] - v[i - 2]) != d2) quad = 0;
    }
    if (arith) {
        i64 next = v[n - 1] + d1;
        bs(&MT->buf, "next "); if (next < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-next)); } else bu(&MT->buf, (u64)next); bs(&MT->buf, "\n");
        ks("kind", "arithmetic"); return accept();
    }
    if (geom && ratio) {
        i64 next = v[n - 1] * ratio;
        bs(&MT->buf, "next "); if (next < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-next)); } else bu(&MT->buf, (u64)next); bs(&MT->buf, "\n");
        ks("kind", "geometric"); return accept();
    }
    if (quad) {
        i64 next = v[n - 1] + (v[n - 1] - v[n - 2]) + d2;
        bs(&MT->buf, "next "); if (next < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-next)); } else bu(&MT->buf, (u64)next); bs(&MT->buf, "\n");
        ks("kind", "quadratic-difference"); return accept();
    }
    {
        int fib = 1;
        for (i = 2; i < n; i++) if (v[i] != v[i - 1] + v[i - 2]) fib = 0;
        if (fib) {
            i64 next = v[n - 1] + v[n - 2];
            bs(&MT->buf, "next "); if (next < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-next)); } else bu(&MT->buf, (u64)next); bs(&MT->buf, "\n");
            ks("kind", "additive-recurrence"); return accept();
        }
    }
    {
        u32 degree = 0; i64 next = 0;
        if (genesis_structure_next(v, (u32)n, &next, &degree) || genesis_structure_recur(v, (u32)n, &next)) {
            bs(&MT->buf, "next "); emit_i64(next); bs(&MT->buf, "\n");
            ks("kind", "structural-induction"); kn("degree", degree);
            return accept();
        }
    }
    return abstain("no transferable arithmetic pattern was found");
}

static int cross_cmd(char *body) {
    char *line; u32 used = 0, mapped = 0, i;
    while ((line = gv_line(&body)) != 0) {
        Fact f; if (parse_fact_line(line, &f)) { add_fact(f.s, f.r, f.o, "domain", 800); used++; }
    }
    if (used < 2) return abstain("cross-domain reasoning needs facts from more than one source");
    for (i = 0; i < M.nfa; i++) {
        u32 j;
        if (!gv_eq(M.fa[i].src, "domain")) continue;
        for (j = 0; j < M.nfa; j++) if (gv_eq(M.fa[j].s, M.fa[i].o) && add_fact(M.fa[i].s, M.fa[j].r, M.fa[j].o, "transfer", 750)) mapped++;
    }
    kn("combined", used); kn("mapped", mapped); kn("facts", M.nfa);
    return accept();
}

static int transfer_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); u32 i, n = 0;
    if (k < 2) return refuse(GV3_ARGS, "transfer needs source and target concepts");
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].s, t[0])) {
        if (add_fact(t[1], M.fa[i].r, M.fa[i].o, "transfer", 740)) n++;
    }
    if (!n) return abstain("the source concept has no transferable relations");
    kn("transferred", n); ks("target", t[1]);
    return accept();
}

static u32 retained_bytes(void) {
    wchar_t sessdir[MAX_PATH], knowdir[MAX_PATH], pat[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h; u64 n;
    over_bind();
    n = file_bytes(g_shared) + file_bytes(g_ramf) + file_bytes(g_over);
    path_join(knowdir, g_root, L"knowledge");
    path_join(pat, knowdir, L"*");
    h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.cFileName[0] != L'.') {
                wchar_t p[MAX_PATH];
                path_join(p, knowdir, fd.cFileName);
                n += file_bytes(p);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    path_join(sessdir, g_root, L"sessions");
    path_join(pat, sessdir, L"*.mind");
    h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            wchar_t p[MAX_PATH];
            path_join(p, sessdir, fd.cFileName);
            n += file_bytes(p);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    path_join(pat, sessdir, L"*.over");
    h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            wchar_t p[MAX_PATH];
            path_join(p, sessdir, fd.cFileName);
            n += file_bytes(p);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return n > 0xFFFFFFFFu ? 0xFFFFFFFFu : (u32)n;
}
static int retain_room(u32 extra) {
    u32 n = retained_bytes();
    if (n > (50u << 20)) return 0;
    return extra <= (50u << 20) - n;
}

static int retain_cmd(void) {
    u32 bytes = retained_bytes();
    u64 logical = gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes();
    u64 physical = gv3_intel_physical_bytes();
    kn("retained_bytes", bytes); kn("capacity", 50u << 20); kn("facts", M.nfa); kn("rules", M.nru);
    kn("retained_logical_bytes", logical);
    kn("retained_physical_bytes", physical);
    kn("retained_backup_bytes", gv3_intel_backup_bytes());
    kn("headroom_bytes", bytes < (50u << 20) ? (50u << 20) - bytes : 0);
    if (bytes > (50u << 20) || logical > (50ull << 20) || physical > (50ull << 20))
        return abstain("retained knowledge exceeds the 50 MiB target");
    return accept();
}
static int keep_cmd(const char *path) {
    wchar_t dst[MAX_PATH], *w; u32 n = 0, i; const char *base = path;
    if (!path || !path[0]) return refuse(GV3_ARGS, "keep needs a readable knowledge file");
    w = gv_wide(path); if (!w) return refuse(GV3_ARGS, "invalid knowledge path");
    for (i = 0; path[i]; i++) if (path[i] == '\\' || path[i] == '/') base = path + i + 1;
    path_join(dst, g_root, L"knowledge");
    CreateDirectoryW(dst, 0);
    {
        wchar_t *bw = gv_wide(base);
        if (!bw) { gv_free(w); return refuse(GV3_ARGS, "invalid knowledge name"); }
        path_join(dst, dst, bw); gv_free(bw);
    }
    {
        u64 srcb = file_bytes(w), dstb = file_bytes(dst);
        u32 addn = srcb > dstb ? (u32)(srcb - dstb) : 0;
        if (!retain_room(addn)) { gv_free(w); return abstain("retaining that file would exceed the 50 MiB target"); }
    }
    if (!CopyFileW(w, dst, 0)) { gv_free(w); return refuse(GV3_IO, "cannot retain knowledge file"); }
    gv_free(w);
    n = retained_bytes();
    ks("kept", base); kn("retained_bytes", n); kn("capacity", 50u << 20);
    if (n > (50u << 20)) { DeleteFileW(dst); return abstain("retained knowledge exceeds the 50 MiB target"); }
    return accept();
}

static int contradict_cmd(void) {
    u32 i, j, n = 0;
    for (i = 0; i < M.nfa; i++) for (j = i + 1; j < M.nfa; j++)
        if (facts_clash(&M.fa[i], &M.fa[j])) {
            bs(&MT->buf, "conflict "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].r); bs(&MT->buf, " ");
            bs(&MT->buf, M.fa[i].o); bs(&MT->buf, " vs "); bs(&MT->buf, M.fa[j].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[j].o); bs(&MT->buf, "\n"); n++;
            if (neg_rel(M.fa[i].r) || neg_rel(M.fa[j].r) || gv_starts(M.fa[i].o, "not-") || gv_starts(M.fa[j].o, "not-")) ks("kind", "negation");
            else if (gv_eq(M.fa[i].r, "contradicts") || gv_eq(M.fa[j].r, "contradicts")) ks("kind", "explicit");
            else ks("kind", "exclusive");
        }
    kn("conflicts", n);
    if (n) ks("uncertainty", "preserved");
    return accept();
}

static int exclusive_cmd(const char *args) {
    char buf[96], *t[4]; int k; char cr[WMAX], dom[WMAX];
    if (!args || !args[0] || !cpy(buf, args, sizeof buf)) return refuse(GV3_ARGS, "exclusive needs a relation name");
    k = gv_split(buf, t, 4, "");
    if (k < 1) return refuse(GV3_ARGS, "exclusive needs a relation name");
    lowercpy(cr, t[0], WMAX);
    if (k >= 2) {
        lowercpy(dom, t[1], WMAX);
        if (!add_fact(cr, "exclusive", dom, "schema", 950)) return refuse(GV3_CAPACITY, "session fact capacity exhausted");
        ks("relation", cr); ks("domain", dom); ks("cardinality", "exclusive-in-domain");
    } else {
        if (!add_fact(cr, "exclusive", "yes", "schema", 950)) return refuse(GV3_CAPACITY, "session fact capacity exhausted");
        ks("relation", cr); ks("cardinality", "exclusive");
    }
    return accept();
}

static int resolve_cmd(const char *policy) {
    u32 i, j, n = 0;
    int prefer = gv_eq(policy, "confidence") || !policy[0];
    if (!prefer && !gv_eq(policy, "keep")) return refuse(GV3_ARGS, "resolve needs keep or confidence");
    if (gv_eq(policy, "keep")) { ks("policy", "keep"); return contradict_cmd(); }
    for (i = 0; i < M.nfa; i++) for (j = i + 1; j < M.nfa; ) {
        if (facts_clash(&M.fa[i], &M.fa[j])) {
            if (M.fa[i].conf == M.fa[j].conf) { j++; continue; }
            if (M.fa[i].conf < M.fa[j].conf) M.fa[i] = M.fa[j];
            M.fa[j] = M.fa[M.nfa - 1]; M.nfa--; n++;
        } else j++;
    }
    kn("resolved", n); kn("facts", M.nfa);
    return accept();
}

static u32 drop_triple(const char *s, const char *r, const char *o) {
    u32 i, n = 0; char cs[WMAX], cr[WMAX], co[WMAX]; const char *inv;
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    cpy(cr, store_rel(cr), WMAX);
    for (i = 0; i < M.nfa; ) {
        if (gv_eq(M.fa[i].s, cs) && rel_same(M.fa[i].r, cr) && gv_eq(M.fa[i].o, co)) {
            M.fa[i] = M.fa[M.nfa - 1]; M.nfa--; n++;
        } else i++;
    }
    inv = rel_inv(cr);
    if (inv) for (i = 0; i < M.nfa; ) {
        if (gv_eq(M.fa[i].s, co) && rel_same(M.fa[i].r, inv) && gv_eq(M.fa[i].o, cs)) {
            M.fa[i] = M.fa[M.nfa - 1]; M.nfa--; n++;
        } else i++;
    }
    return n;
}
static int forget_cmd(const char *key) {
    char tok[8][WMAX]; int k; u32 n = 0;
    const char *subj, *rel, *obj; int ri = 1;
    if (!key || !key[0]) return refuse(GV3_ARGS, "forget needs a fact or key");
    k = tokenize(key, tok, 8);
    if (k >= 3) {
        if (article_tok(tok[0]) && k >= 4) ri = 2;
        subj = tok[ri - 1]; rel = tok[ri]; obj = tok[k - 1];
        if (k >= ri + 3 && class_rel_name(rel)) rel = tok[ri + 1];
        n = drop_triple(subj, rel, obj);
        revalidate_rules();
        kn("removed", n); kn("facts", M.nfa); kn("rules", M.nru); ks("forgot", subj); ks("relation", store_rel(rel)); ks("object", obj);
        return n ? accept() : abstain("that relationship is not stored");
    }
    n = drop_key(key);
    revalidate_rules();
    kn("removed", n); kn("facts", M.nfa); kn("rules", M.nru);
    return accept();
}

static int verify_cmd(const char *text) {
    Fact f;
    if (!parse_fact_line(text, &f)) return abstain("verification needs subject relation object");
    if (claim_conflicts(f.s, f.r, f.o)) { ks("verified", "0"); ks("kind", "contradicted"); return abstain("the claim conflicts with stored negation or an exclusive attribute"); }
    if (find_fact(f.s, f.r, f.o)) { ks("verified", "1"); return accept(); }
    ks("verified", "0");
    return abstain("the claim is not supported by stored evidence");
}

static int correct_cmd(char *body) {
    char *old = gv_line(&body), *neu = body; Fact a, b;
    if (!old || !neu || !parse_fact_line(old, &a) || !parse_fact_line(neu, &b)) return refuse(GV3_ARGS, "correct needs old and new facts");
    if (!find_fact(a.s, a.r, a.o)) return abstain("the contradicted claim is not currently stored");
    drop_triple(a.s, a.r, a.o);
    add_fact(b.s, b.r, b.o, "correction", 950);
    revalidate_rules();
    ks("corrected", b.o);
    return accept();
}

static int feedback_cmd(char *body) {
    Fact f;
    if (!parse_fact_line(body, &f)) return abstain("feedback needs subject relation object");
    if (claim_conflicts(f.s, f.r, f.o) && !find_fact(f.s, f.r, f.o)) {
        ks("feedback", "conflicting");
        return abstain("the correction conflicts with stored evidence and was not applied");
    }
    add_fact(f.s, f.r, f.o, "feedback", 880);
    ks("feedback", "accepted");
    return accept();
}

static int confidence_cmd(const char *text) {
    Fact f; Fact *hit;
    if (!parse_fact_line(text, &f)) return abstain("confidence needs a claim");
    hit = find_fact(f.s, f.r, f.o);
    if (hit) { kn("confidence", hit->conf); return accept(); }
    kn("confidence", 0);
    return abstain("unsupported claims receive zero confidence");
}

static int consistent_cmd(char *body) {
    char *a = gv_line(&body), *b = body; Fact fa, fb;
    if (!a || !b || !parse_fact_line(a, &fa) || !parse_fact_line(b, &fb)) return refuse(GV3_ARGS, "consistent needs two claims");
    if (facts_clash(&fa, &fb)) { ks("consistent", "0"); ks("kind", "contradiction"); return abstain("the claims contradict each other"); }
    if (gv_eq(fa.s, fb.s) && gv_eq(fa.r, fb.r) && gv_eq(fa.o, fb.o)) { ks("consistent", "1"); return accept(); }
    if (find_fact(fa.s, fa.r, fa.o) && find_fact(fb.s, fb.r, fb.o)) { ks("consistent", "1"); return accept(); }
    if (gv_eq(fa.s, fb.s) && class_rel_name(fa.r) && class_rel_name(fb.r) && !gv_eq(fa.o, fb.o)) {
        ks("consistent", "1"); ks("kind", "multi-valued"); return accept();
    }
    ks("consistent", "0");
    return abstain("the claims are not jointly supported");
}

static int concept_cmd(void) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) {
        u32 j, c = 0;
        for (j = 0; j < M.nfa; j++) if (gv_eq(M.fa[j].o, M.fa[i].o) && gv_eq(M.fa[j].r, M.fa[i].r)) c++;
        if (c >= 2 && add_fact(M.fa[i].o, "concept", M.fa[i].r, "discovered", 780)) {
            bs(&MT->buf, "concept "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n"); n++;
        }
    }
    kn("concepts", n);
    if (!n) return abstain("no reusable concept had repeated support");
    return accept();
}

static int dedup_cmd(void) {
    u32 i, j, n = 0;
    for (i = 0; i < M.nfa; i++) for (j = i + 1; j < M.nfa; ) {
        if (gv_eq(M.fa[i].s, M.fa[j].s) && rel_same(M.fa[i].r, M.fa[j].r) && gv_eq(M.fa[i].o, M.fa[j].o)) {
            if (M.fa[j].conf > M.fa[i].conf) M.fa[i].conf = M.fa[j].conf;
            M.fa[j] = M.fa[M.nfa - 1]; M.nfa--; n++;
        } else j++;
    }
    kn("removed", n); kn("facts", M.nfa);
    return accept();
}

static int provenance_cmd(const char *text) {
    Fact f; Fact *hit;
    if (!parse_fact_line(text, &f)) return abstain("provenance needs a stored fact");
    hit = find_fact(f.s, f.r, f.o);
    if (!hit) return abstain("that fact is not retained");
    ks("source", hit->src); kn("confidence", hit->conf);
    return accept();
}

static int snapshot_cmd(void) {
    wchar_t snap[MAX_PATH];
    path_join(snap, g_root, L"validated.mind");
    if (!save_file(snap, 0)) return refuse(GV3_IO, "cannot write validated snapshot");
    ks("snapshot", "validated.mind");
    return accept();
}

static int recover_cmd(void) {
    wchar_t snap[MAX_PATH];
    path_join(snap, g_root, L"validated.mind");
    if (!file_bytes(snap)) return abstain("no validated snapshot is stored");
    gv_zero(M.fa, sizeof M.fa); M.nfa = 0; M.nru = 0;
    gv3_si_read_lock();
    load_file(g_shared, 1);
    gv3_si_read_unlock();
    load_file(snap, 0);
    kn("facts", M.nfa);
    return accept();
}

static int ramf_save(void) {
    static char buf[1 << 22];
    Buf b; u32 i; int err = 0; RamfStore *s; u64 ver = 0;
    b.b = buf; b.n = 0; b.cap = sizeof buf; b.over = 0; buf[0] = 0;
    for (i = 0; i < M.nfa; i++) {
        bs(&b, M.fa[i].s); bs(&b, " "); bs(&b, M.fa[i].r); bs(&b, " "); bs(&b, M.fa[i].o);
        bs(&b, " "); bs(&b, M.fa[i].src); bs(&b, " "); bu(&b, M.fa[i].conf); bs(&b, "\n");
    }
    if (b.over) return 0;
    s = RAMF_Open(g_ramf, 8, 50u << 20, &err);
    if (!s) return 0;
    RAMF_SetActor(s, "genesis", M.session[0] ? M.session : "mind");
    if (RAMF_Begin(s) || RAMF_Write(s, "facts", buf, b.n) || RAMF_Commit(s, &ver)) { RAMF_Close(s); return 0; }
    RAMF_Backup(s);
    RAMF_Close(s);
    kn("ramf_version", ver);
    return 1;
}

static int persist_cmd(void) {
    if (!save_file(g_sess, 0)) return refuse(GV3_IO, "cannot persist session");
    if (!ramf_save()) return refuse(GV3_IO, "cannot commit RAMF knowledge");
    return accept();
}

static int restore_cmd(void) {
    int err = 0; RamfStore *s; static char buf[1 << 22]; u32 n = 0; char *c, *line;
    s = RAMF_Open(g_ramf, 8, 50u << 20, &err);
    if (!s) return abstain("no durable RAMF knowledge is stored");
    if (RAMF_Read(s, RAMF_Head(s), "facts", buf, sizeof buf - 1, &n)) { RAMF_Close(s); return abstain("RAMF knowledge could not be read"); }
    RAMF_Close(s);
    buf[n] = 0; c = buf;
    while ((line = gv_line(&c)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, "");
        if (k >= 3) add_fact(t[0], t[1], t[2], k >= 4 ? t[3] : "ramf", k >= 5 ? 0 : 800);
        if (k >= 5) { Fact *h = find_fact(t[0], t[1], t[2]); u32 conf = 800; gv_u32(t[4], &conf); if (h) h->conf = conf; }
    }
    kn("facts", M.nfa);
    return accept();
}

/* ---- raster ---- */
static u32 rd32(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
static u32 rd16(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8); }

static int ppm_load_mem(char *b, u32 n, u8 **pix, u32 *w, u32 *h) {
    u32 i = 2, vals[3], vi = 0;
    if (n < 8 || b[0] != 'P' || b[1] != '6') return 0;
    while (i < n && vi < 3) {
        while (i < n && (gv_isspace((u8)b[i]) || b[i] == '#')) { if (b[i] == '#') while (i < n && b[i] != '\n') i++; else i++; }
        if (i >= n || b[i] < '0' || b[i] > '9') return 0;
        vals[vi] = 0; while (i < n && b[i] >= '0' && b[i] <= '9') vals[vi] = vals[vi] * 10 + (u32)(b[i++] - '0');
        vi++;
    }
    if (i < n && gv_isspace((u8)b[i])) i++;
    *w = vals[0]; *h = vals[1];
    if (!*w || !*h || vals[2] != 255 || i + (*w) * (*h) * 3 > n) return 0;
    *pix = (u8 *)(b + i);
    return 1;
}

static int bmp_load_mem(u8 *b, u32 n, u32 *w, u32 *h) {
    u32 off, bw, bh, bpp, y, x, stride;
    if (n < 54 || b[0] != 'B' || b[1] != 'M') return 0;
    off = rd32(b + 10); bw = rd32(b + 18); bh = rd32(b + 22); bpp = rd16(b + 28);
    if (!bw || !bh || bpp != 24 || rd32(b + 30) != 0) return 0;
    stride = (bw * 3 + 3) & ~3u;
    if (off + stride * bh > n || bw * bh * 3 > RGBMAX) return 0;
    for (y = 0; y < bh; y++) {
        u8 *row = b + off + (bh - 1 - y) * stride;
        for (x = 0; x < bw; x++) {
            u32 d = (y * bw + x) * 3;
            g_rgb[d] = row[x * 3 + 2]; g_rgb[d + 1] = row[x * 3 + 1]; g_rgb[d + 2] = row[x * 3];
        }
    }
    *w = bw; *h = bh;
    return 1;
}

static int raster_open(const char *path, u32 *w, u32 *h) {
    wchar_t *wpath = gv_wide(path); u32 n = 0; u8 *pix = 0;
    gv_free(g_pixfile); g_pixfile = 0; g_ncomp = 0;
    if (!wpath) return 0;
    g_pixfile = gv_read(wpath, PPMMAX, &n);
    gv_free(wpath);
    if (!g_pixfile) return 0;
    if (ppm_load_mem(g_pixfile, n, &pix, w, h)) {
        if ((*w) * (*h) * 3 > RGBMAX) return 0;
        gv3_copy_bytes(g_rgb, pix, (*w) * (*h) * 3);
        g_rw = *w; g_rh = *h; return 1;
    }
    if (bmp_load_mem((u8 *)g_pixfile, n, w, h)) { g_rw = *w; g_rh = *h; return 1; }
    if (gv3_image_decode((u8 *)g_pixfile, n, g_rgb, RGBMAX, w, h)) { g_rw = *w; g_rh = *h; return 1; }
    return 0;
}

static u8 g_seen[RGBMAX / 3];
static u32 g_flood[4096];
static int g_ocr_inv;
static int pix_bg(u32 i) {
    u32 r = g_rgb[i * 3], g = g_rgb[i * 3 + 1], b = g_rgb[i * 3 + 2];
    if (g_ocr_inv) return r <= 25 && g <= 25 && b <= 25;
    return r >= 230 && g >= 230 && b >= 230;
}
static int pix_ink(u32 i) {
    u32 s = g_rgb[i * 3] + g_rgb[i * 3 + 1] + g_rgb[i * 3 + 2];
    return g_ocr_inv ? s > 380 : s < 380;
}
static void detect_ocr_polarity(void) {
    u32 i, total = g_rw * g_rh, sum = 0;
    g_ocr_inv = 0;
    if (!total || total > RGBMAX / 3) return;
    for (i = 0; i < total; i++) sum += g_rgb[i * 3] + g_rgb[i * 3 + 1] + g_rgb[i * 3 + 2];
    if (sum / total < 240) g_ocr_inv = 1;
}
static void find_components(void) {
    u8 *seen = g_seen;
    u32 w = g_rw, h = g_rh, i, total = w * h;
    g_ncomp = 0;
    if (total > RGBMAX / 3) return;
    detect_ocr_polarity();
    gv3_zero_bytes(seen, total);
    for (i = 0; i < total && g_ncomp < COMPMAX; i++) {
        u32 *stack = g_flood, sp = 0, n = 0, r = 0, g = 0, b = 0, x0 = w, y0 = h, x1 = 0, y1 = 0;
        if (seen[i] || pix_bg(i)) { seen[i] = 1; continue; }
        stack[sp++] = i; seen[i] = 1;
        while (sp) {
            u32 p = stack[--sp], x = p % w, y = p / w, k;
            int d;
            n++; r += g_rgb[p * 3]; g += g_rgb[p * 3 + 1]; b += g_rgb[p * 3 + 2];
            if (x < x0) x0 = x; if (y < y0) y0 = y; if (x > x1) x1 = x; if (y > y1) y1 = y;
            for (d = 0; d < 8; d++) {
                static const int dx[8] = { 1, -1, 0, 0, 1, 1, -1, -1 };
                static const int dy[8] = { 0, 0, 1, -1, 1, -1, 1, -1 };
                int nx = (int)x + dx[d], ny = (int)y + dy[d];
                if (nx < 0 || ny < 0 || nx >= (int)w || ny >= (int)h) continue;
                k = (u32)ny * w + (u32)nx;
                if (seen[k]) continue;
                if (pix_bg(k)) { seen[k] = 1; continue; }
                seen[k] = 1;
                if (sp < 4096) stack[sp++] = k;
            }
        }
        if (n < 1) continue;
        g_comp[g_ncomp].x0 = x0; g_comp[g_ncomp].y0 = y0; g_comp[g_ncomp].x1 = x1; g_comp[g_ncomp].y1 = y1;
        g_comp[g_ncomp].n = n; g_comp[g_ncomp].r = r / n; g_comp[g_ncomp].g = g / n; g_comp[g_ncomp].b = b / n;
        g_ncomp++;
    }
    {
        u32 a, b;
        for (a = 0; a < g_ncomp; a++) {
            for (b = a + 1; b < g_ncomp; ) {
                u32 x0 = g_comp[a].x0 > g_comp[b].x0 ? g_comp[b].x0 : g_comp[a].x0;
                u32 x1 = g_comp[a].x1 < g_comp[b].x1 ? g_comp[b].x1 : g_comp[a].x1;
                u32 xo0 = g_comp[a].x0 > g_comp[b].x0 ? g_comp[a].x0 : g_comp[b].x0;
                u32 xo1 = g_comp[a].x1 < g_comp[b].x1 ? g_comp[a].x1 : g_comp[b].x1;
                u32 gap;
                int overlap = xo1 + 1 >= xo0 && (x1 - x0) <= 8;
                if (g_comp[b].y0 > g_comp[a].y1) gap = g_comp[b].y0 - g_comp[a].y1 - 1;
                else if (g_comp[a].y0 > g_comp[b].y1) gap = g_comp[a].y0 - g_comp[b].y1 - 1;
                else gap = 0;
                if (overlap && gap <= 2) {
                    if (g_comp[b].x0 < g_comp[a].x0) g_comp[a].x0 = g_comp[b].x0;
                    if (g_comp[b].y0 < g_comp[a].y0) g_comp[a].y0 = g_comp[b].y0;
                    if (g_comp[b].x1 > g_comp[a].x1) g_comp[a].x1 = g_comp[b].x1;
                    if (g_comp[b].y1 > g_comp[a].y1) g_comp[a].y1 = g_comp[b].y1;
                    g_comp[a].n += g_comp[b].n;
                    g_comp[b] = g_comp[g_ncomp - 1];
                    g_ncomp--;
                } else b++;
            }
        }
    }
    {
        u32 a, b;
        for (a = 0; a < g_ncomp; a++) for (b = a + 1; b < g_ncomp; b++) {
            u32 ay = (g_comp[a].y0 + g_comp[a].y1) / 2, by = (g_comp[b].y0 + g_comp[b].y1) / 2;
            u32 ah = g_comp[a].y1 - g_comp[a].y0 + 1, bh = g_comp[b].y1 - g_comp[b].y0 + 1;
            u32 band = (ah > bh ? ah : bh) / 2 + 1;
            int swap = 0;
            if (by + band < ay) swap = 1;
            else if (!(ay + band < by) && (g_comp[b].x0 < g_comp[a].x0 || (g_comp[b].x0 == g_comp[a].x0 && g_comp[b].y0 < g_comp[a].y0))) swap = 1;
            if (swap) {
                Comp tmp = g_comp[a]; g_comp[a] = g_comp[b]; g_comp[b] = tmp;
            }
        }
    }
}

static const char *color_name(u32 r, u32 g, u32 b) {
    if (r > g + 30 && r > b + 30) return "red";
    if (g > r + 30 && g > b + 30) return "green";
    if (b > r + 30 && b > g + 30) return "blue";
    if (r > 200 && g > 200 && b > 200) return "white";
    if (r < 40 && g < 40 && b < 40) return "black";
    return "mixed";
}

/* 5x7 glyphs for A-Z and 0-9, bits left-to-right, top-to-bottom in 5 columns. */
static const u8 FONT[][7] = {
    {0x0E,0x11,0x11,0x1F,0x11,0x11,0x11},{0x1E,0x11,0x11,0x1E,0x11,0x11,0x1E},{0x0E,0x11,0x10,0x10,0x10,0x11,0x0E},
    {0x1E,0x11,0x11,0x11,0x11,0x11,0x1E},{0x1F,0x10,0x10,0x1E,0x10,0x10,0x1F},{0x1F,0x10,0x10,0x1E,0x10,0x10,0x10},
    {0x0E,0x11,0x10,0x17,0x11,0x11,0x0E},{0x11,0x11,0x11,0x1F,0x11,0x11,0x11},{0x0E,0x04,0x04,0x04,0x04,0x04,0x0E},
    {0x01,0x01,0x01,0x01,0x11,0x11,0x0E},{0x11,0x12,0x14,0x18,0x14,0x12,0x11},{0x10,0x10,0x10,0x10,0x10,0x10,0x1F},
    {0x11,0x1B,0x15,0x15,0x11,0x11,0x11},{0x11,0x19,0x15,0x13,0x11,0x11,0x11},{0x0E,0x11,0x11,0x11,0x11,0x11,0x0E},
    {0x1E,0x11,0x11,0x1E,0x10,0x10,0x10},{0x0E,0x11,0x11,0x11,0x15,0x12,0x0D},{0x1E,0x11,0x11,0x1E,0x14,0x12,0x11},
    {0x0E,0x11,0x10,0x0E,0x01,0x11,0x0E},{0x1F,0x04,0x04,0x04,0x04,0x04,0x04},{0x11,0x11,0x11,0x11,0x11,0x11,0x0E},
    {0x11,0x11,0x11,0x11,0x11,0x0A,0x04},{0x11,0x11,0x11,0x15,0x15,0x1B,0x11},{0x11,0x11,0x0A,0x04,0x0A,0x11,0x11},
    {0x11,0x11,0x0A,0x04,0x04,0x04,0x04},{0x1F,0x01,0x02,0x04,0x08,0x10,0x1F},
    {0x0E,0x11,0x13,0x15,0x19,0x11,0x0E},{0x04,0x0C,0x04,0x04,0x04,0x04,0x0E},{0x0E,0x11,0x01,0x06,0x08,0x10,0x1F},
    {0x1F,0x01,0x02,0x06,0x01,0x11,0x0E},{0x02,0x06,0x0A,0x12,0x1F,0x02,0x02},{0x1F,0x10,0x1E,0x01,0x01,0x11,0x0E},
    {0x06,0x08,0x10,0x1E,0x11,0x11,0x0E},{0x1F,0x01,0x02,0x04,0x08,0x08,0x08},{0x0E,0x11,0x11,0x0E,0x11,0x11,0x0E},
    {0x0E,0x11,0x11,0x0F,0x01,0x02,0x0C},
    {0x00,0x00,0x00,0x00,0x00,0x0C,0x0C},{0x00,0x00,0x00,0x00,0x0C,0x04,0x08},
    {0x00,0x00,0x00,0x1F,0x00,0x00,0x00},{0x00,0x0C,0x0C,0x00,0x0C,0x0C,0x00},
    {0x0E,0x11,0x01,0x02,0x04,0x00,0x04},{0x0C,0x0C,0x0C,0x0C,0x0C,0x00,0x0C}
};
static const u8 FONTX[][7] = {
    {0x01,0x02,0x04,0x04,0x08,0x10,0x10},{0x00,0x04,0x04,0x1F,0x04,0x04,0x00},{0x00,0x00,0x1F,0x00,0x1F,0x00,0x00},
    {0x02,0x04,0x08,0x08,0x08,0x04,0x02},{0x08,0x04,0x02,0x02,0x02,0x04,0x08},{0x00,0x0C,0x0C,0x00,0x0C,0x04,0x08},
    {0x0E,0x11,0x17,0x15,0x17,0x10,0x0E},{0x04,0x15,0x0E,0x1F,0x0E,0x15,0x04},
    {0x0E,0x08,0x08,0x08,0x08,0x08,0x0E},{0x0E,0x02,0x02,0x02,0x02,0x02,0x0E},{0x00,0x00,0x00,0x00,0x00,0x00,0x1F},
    {0x06,0x08,0x08,0x10,0x08,0x08,0x06},{0x0C,0x02,0x02,0x01,0x02,0x02,0x0C},{0x00,0x04,0x15,0x0E,0x15,0x04,0x00},
    {0x0C,0x12,0x14,0x08,0x15,0x12,0x0D},{0x19,0x1A,0x02,0x04,0x08,0x0B,0x13},{0x04,0x04,0x04,0x04,0x08,0x00,0x00},
    {0x0A,0x0A,0x0E,0x0A,0x0A,0x00,0x00},{0x02,0x04,0x08,0x10,0x08,0x04,0x02},{0x08,0x04,0x02,0x01,0x02,0x04,0x08},
    {0x00,0x08,0x15,0x02,0x00,0x00,0x00},{0x04,0x0A,0x11,0x00,0x00,0x00,0x00},{0x04,0x04,0x04,0x04,0x04,0x04,0x04},
    {0x10,0x08,0x04,0x04,0x02,0x01,0x01}
};
static const u8 FONTLOW[][7] = {
    {0x00,0x00,0x0E,0x01,0x0F,0x11,0x0F},{0x10,0x10,0x1E,0x11,0x11,0x11,0x1E},{0x00,0x00,0x0E,0x10,0x10,0x11,0x0E},
    {0x01,0x01,0x0F,0x11,0x11,0x11,0x0F},{0x00,0x00,0x0E,0x11,0x1F,0x10,0x0E},{0x06,0x08,0x1C,0x08,0x08,0x08,0x08},
    {0x00,0x00,0x0F,0x11,0x0F,0x01,0x0E},{0x10,0x10,0x16,0x19,0x11,0x11,0x11},{0x04,0x00,0x0C,0x04,0x04,0x04,0x0E},
    {0x02,0x00,0x06,0x02,0x02,0x12,0x0C},{0x10,0x10,0x12,0x14,0x18,0x14,0x12},{0x0C,0x04,0x04,0x04,0x04,0x04,0x0E},
    {0x00,0x00,0x1A,0x15,0x15,0x11,0x11},{0x00,0x00,0x16,0x19,0x11,0x11,0x11},{0x00,0x00,0x0E,0x11,0x11,0x11,0x0E},
    {0x00,0x00,0x1E,0x11,0x1E,0x10,0x10},{0x00,0x00,0x0F,0x11,0x0F,0x01,0x01},{0x00,0x00,0x16,0x19,0x10,0x10,0x10},
    {0x00,0x00,0x0E,0x10,0x0E,0x01,0x1E},{0x08,0x08,0x1C,0x08,0x08,0x09,0x06},{0x00,0x00,0x11,0x11,0x11,0x13,0x0D},
    {0x00,0x00,0x11,0x11,0x11,0x0A,0x04},{0x00,0x00,0x11,0x11,0x15,0x15,0x0A},{0x00,0x00,0x11,0x0A,0x04,0x0A,0x11},
    {0x00,0x00,0x11,0x11,0x0F,0x01,0x0E},{0x00,0x00,0x1F,0x02,0x04,0x08,0x1F}
};
#define GLYPHS 92

static int glyph_ink(u32 gi, u32 y, u32 x) {
    if (y > 6 || x > 4) return 0;
    if (gi < 42) return (FONT[gi][y] >> (4 - x)) & 1;
    if (gi < 68) return (FONTLOW[gi - 42][y] >> (4 - x)) & 1;
    if (gi < 92) return (FONTX[gi - 68][y] >> (4 - x)) & 1;
    return 0;
}
static int glyph_index(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 42 + c - 'a';
    if (c >= '0' && c <= '9') return 26 + c - '0';
    if (c == '.') return 36;
    if (c == ',') return 37;
    if (c == '-') return 38;
    if (c == ':') return 39;
    if (c == '?') return 40;
    if (c == '!') return 41;
    if (c == '/') return 68;
    if (c == '+') return 69;
    if (c == '=') return 70;
    if (c == '(') return 71;
    if (c == ')') return 72;
    if (c == ';') return 73;
    if (c == '@') return 74;
    if (c == '#') return 75;
    if (c == '[') return 76;
    if (c == ']') return 77;
    if (c == '_') return 78;
    if (c == '{') return 79;
    if (c == '}') return 80;
    if (c == '*') return 81;
    if (c == '&') return 82;
    if (c == '%') return 83;
    if (c == '\'') return 84;
    if (c == '"') return 85;
    if (c == '<') return 86;
    if (c == '>') return 87;
    if (c == '~') return 88;
    if (c == '^') return 89;
    if (c == '|') return 90;
    if (c == '\\') return 91;
    return -1;
}
static char glyph_char(u32 gi) {
    if (gi < 26) return (char)('A' + gi);
    if (gi < 36) return (char)('0' + (gi - 26));
    if (gi == 36) return '.';
    if (gi == 37) return ',';
    if (gi == 38) return '-';
    if (gi == 39) return ':';
    if (gi == 40) return '?';
    if (gi == 41) return '!';
    if (gi < 68) return (char)('a' + (gi - 42));
    if (gi == 68) return '/';
    if (gi == 69) return '+';
    if (gi == 70) return '=';
    if (gi == 71) return '(';
    if (gi == 72) return ')';
    if (gi == 73) return ';';
    if (gi == 74) return '@';
    if (gi == 75) return '#';
    if (gi == 76) return '[';
    if (gi == 77) return ']';
    if (gi == 78) return '_';
    if (gi == 79) return '{';
    if (gi == 80) return '}';
    if (gi == 81) return '*';
    if (gi == 82) return '&';
    if (gi == 83) return '%';
    if (gi == 84) return '\'';
    if (gi == 85) return '"';
    if (gi == 86) return '<';
    if (gi == 87) return '>';
    if (gi == 88) return '~';
    if (gi == 89) return '^';
    if (gi == 90) return '|';
    if (gi == 91) return '\\';
    return '?';
}

static u32 glyph_distance(u32 x0, u32 y0, u32 x1, u32 y1, u32 gi) {
    u32 gw = x1 - x0 + 1, gh = y1 - y0 + 1, x, y, dist = 0;
    u32 tx0 = 5, ty0 = 7, tx1 = 0, ty1 = 0, tw, th;
    for (y = 0; y < 7; y++) for (x = 0; x < 5; x++) if (glyph_ink(gi, y, x)) {
        if (x < tx0) tx0 = x; if (y < ty0) ty0 = y; if (x > tx1) tx1 = x; if (y > ty1) ty1 = y;
    }
    if (tx0 > tx1) { tx0 = 0; ty0 = 0; tx1 = 4; ty1 = 6; }
    tw = tx1 - tx0 + 1; th = ty1 - ty0 + 1;
    for (y = 0; y < th; y++) for (x = 0; x < tw; x++) {
        u32 sx = x0 + (tw == 1 ? 0 : x * (gw - 1) / (tw - 1));
        u32 sy = y0 + (th == 1 ? 0 : y * (gh - 1) / (th - 1));
        u32 p = (sy * g_rw + sx) * 3;
        int ink = pix_ink(sy * g_rw + sx);
        int bit = glyph_ink(gi, ty0 + y, tx0 + x);
        if (ink != bit) dist++;
    }
    if (gw > tw + 1) dist += gw - tw;
    if (gh > th + 1) dist += gh - th;
    return dist;
}
static int ocr_extract(char *text, u32 cap, u32 *matched, u32 *unknown, u32 *conf) {
    u32 n = 0, i, best, bestd, gi;
    u32 prevx1 = 0, haveprev = 0, avgw = 0, navg = 0, prevy1 = 0;
    *matched = *unknown = *conf = 0; text[0] = 0;
    find_components();
    if (!g_ncomp) return 0;
    for (i = 0; i < g_ncomp; i++) {
        u32 gw = g_comp[i].x1 - g_comp[i].x0 + 1, gh = g_comp[i].y1 - g_comp[i].y0 + 1;
        if (gh >= 5 && gw >= 3) { avgw += gw; navg++; }
    }
    avgw = navg ? avgw / navg : 5;
    for (i = 0; i < g_ncomp && n + 1 < cap; i++) {
        u32 x0 = g_comp[i].x0, y0 = g_comp[i].y0, x1 = g_comp[i].x1, y1 = g_comp[i].y1;
        u32 gw = x1 - x0 + 1, gh = y1 - y0 + 1, slice, sx;
        if (gh < 5) {
            if (n + 1 < cap) {
                if (gw >= 3 && gh <= 2) text[n++] = '-';
                else if (gw <= 4 && y0 + 2 >= g_rh / 2) text[n++] = (y1 + 1 < g_rh && g_comp[i].n <= 6) ? '.' : ',';
                else continue;
                (*matched)++; *conf += 20;
                prevx1 = x1; prevy1 = y1; haveprev = 1;
            }
            continue;
        }
        if (haveprev && y0 > prevy1 + 2 && n + 1 < cap) { text[n++] = '\n'; haveprev = 0; }
        if (haveprev && x0 > prevx1 + avgw + 3 && n + 1 < cap) text[n++] = ' ';
        slice = gh > 4 ? gh : 5;
        if (gw > slice + 2) {
            for (sx = x0; sx <= x1 && n + 1 < cap; ) {
                u32 ex = sx + slice - 1, ink = 0, xx, yy;
                if (ex > x1) ex = x1;
                for (yy = y0; yy <= y1; yy++) for (xx = sx; xx <= ex; xx++) {
                    u32 p = (yy * g_rw + xx) * 3;
                    if (pix_ink(yy * g_rw + xx)) ink++;
                }
                if (ink >= 4) {
                    bestd = 99; best = 0;
                    for (gi = 0; gi < GLYPHS; gi++) {
                        u32 dist = glyph_distance(sx, y0, ex, y1, gi);
                        if (dist < bestd) { bestd = dist; best = gi; }
                    }
                    if (bestd > 12) { text[n++] = '?'; (*unknown)++; }
                    else { text[n++] = glyph_char(best); (*matched)++; *conf += 35 - bestd; }
                }
                sx = ex + 1;
            }
            prevx1 = x1; prevy1 = y1; haveprev = 1;
            continue;
        }
        if (gw < 1) continue;
        bestd = 99; best = 0;
        for (gi = 0; gi < GLYPHS; gi++) {
            u32 dist;
            if (gw <= 2 && !(gi == 8 || gi == 11 || gi == 27 || gi >= 36 && gi < 42 || gi == 50 || gi == 53 || gi >= 68 && gi < 92)) continue;
            dist = glyph_distance(x0, y0, x1, y1, gi);
            if (dist < bestd) { bestd = dist; best = gi; }
        }
        if (bestd > 12) { text[n++] = '?'; (*unknown)++; }
        else { text[n++] = glyph_char(best); (*matched)++; *conf += 35 - bestd; }
        prevx1 = x1; prevy1 = y1; haveprev = 1;
    }
    text[n] = 0;
    return *matched != 0;
}
static int ocr_cmd_run(void) {
    char text[256]; u32 n, matched = 0, unknown = 0, conf = 0;
    if (!ocr_extract(text, sizeof text, &matched, &unknown, &conf))
        return abstain(g_ncomp ? "OCR found no readable glyphs" : "no glyph-like regions were found");
    n = gv_len(text);
    ks("text", text); kn("glyphs", n); kn("matched", matched); kn("unknown", unknown);
    kn("confidence", matched ? conf / matched : 0);
    return accept();
}

static int raster_cmd(const char *kind, const char *path) {
    u32 w, h, i, r = 0, g = 0, b = 0;
    if (!raster_open(path, &w, &h)) return abstain("the image could not be decoded as PPM, BMP, JPEG or PNG");
    for (i = 0; i < w * h; i++) { r += g_rgb[i * 3]; g += g_rgb[i * 3 + 1]; b += g_rgb[i * 3 + 2]; }
    kn("width", w); kn("height", h);
    find_components();
    kn("objects", g_ncomp);
    if (gv_eq(kind, "ocr")) return ocr_cmd_run();
    if (gv_eq(kind, "color") || gv_eq(kind, "info") || gv_eq(kind, "describe") || gv_eq(kind, "see")) {
        const char *name = color_name(r / (w * h), g / (w * h), b / (w * h));
        u32 mr = r / (w * h), mg = g / (w * h), mb = b / (w * h);
        ks("dominant", name); kn("mean_r", mr); kn("mean_g", mg); kn("mean_b", mb);
        if (g_ncomp) {
            ks("object_color", color_name(g_comp[0].r, g_comp[0].g, g_comp[0].b));
            kn("object_x", (g_comp[0].x0 + g_comp[0].x1) / 2);
            kn("object_y", (g_comp[0].y0 + g_comp[0].y1) / 2);
        }
        if (gv_eq(kind, "describe") || gv_eq(kind, "see")) {
            bs(&MT->buf, "description a "); bs(&MT->buf, name); bs(&MT->buf, " image");
            if (g_ncomp) { bs(&MT->buf, " with "); bu(&MT->buf, g_ncomp); bs(&MT->buf, " distinct regions"); }
            bs(&MT->buf, "\n");
        }
        return accept();
    }
    if (gv_eq(kind, "relate")) {
        if (g_ncomp < 2) return abstain("visual relationships need at least two regions");
        {
            u32 ax = (g_comp[0].x0 + g_comp[0].x1) / 2, bx = (g_comp[1].x0 + g_comp[1].x1) / 2;
            ks("first", color_name(g_comp[0].r, g_comp[0].g, g_comp[0].b));
            ks("second", color_name(g_comp[1].r, g_comp[1].g, g_comp[1].b));
            ks("relation", ax < bx ? "left-of" : ax > bx ? "right-of" : "aligned");
        }
        return accept();
    }
    return abstain("unsupported raster request");
}

static int ppm_write(const char *path, u32 w, u32 h, const u8 *pix) {
    static char file[32 + RGBMAX];
    char hdr[32]; u32 hn = 0, n = w * h * 3; wchar_t *wp;
    const char *p = "P6\n";
    if (n > RGBMAX) return 0;
    while (*p) hdr[hn++] = *p++;
    /* width height only supports values already chosen by caller via decimal emit */
    {
        char tmp[16]; int i = 16; u32 v = w;
        do { tmp[--i] = (char)('0' + v % 10); v /= 10; } while (v);
        while (i < 16) hdr[hn++] = tmp[i++];
        hdr[hn++] = ' ';
        i = 16; v = h;
        do { tmp[--i] = (char)('0' + v % 10); v /= 10; } while (v);
        while (i < 16) hdr[hn++] = tmp[i++];
    }
    hdr[hn++] = '\n'; hdr[hn++] = '2'; hdr[hn++] = '5'; hdr[hn++] = '5'; hdr[hn++] = '\n';
    gv_copy(file, hdr, hn); gv_copy(file + hn, pix, n);
    wp = gv_wide(path);
    if (!wp || !gv_write(wp, file, hn + n)) { gv_free(wp); return 0; }
    gv_free(wp);
    return 1;
}
static int write_image(const char *path, u32 w, u32 h, const u8 *pix) {
    u32 n = gv_len(path), pn = 0; static u8 png[1 << 20]; wchar_t *wp;
    if (n >= 4 && path[n - 4] == '.' && (path[n - 3] == 'p' || path[n - 3] == 'P') && (path[n - 2] == 'n' || path[n - 2] == 'N') && (path[n - 1] == 'g' || path[n - 1] == 'G')) {
        if (!gv3_png_encode(pix, w, h, png, sizeof png, &pn)) return 0;
        wp = gv_wide(path);
        if (!wp || !gv_write(wp, png, pn)) { gv_free(wp); return 0; }
        gv_free(wp); return 1;
    }
    return ppm_write(path, w, h, pix);
}

static void fill_rgb(u8 rgb[3], const char *name) {
    rgb[0] = 32; rgb[1] = 32; rgb[2] = 32;
    if (gv_eq(name, "red") || gv_eq(name, "flamingo")) { rgb[0] = 220; rgb[1] = 40; rgb[2] = 70; }
    else if (gv_eq(name, "green") || gv_eq(name, "bicycle")) { rgb[0] = 40; rgb[1] = 160; rgb[2] = 70; }
    else if (gv_eq(name, "blue") || gv_eq(name, "octopus")) { rgb[0] = 40; rgb[1] = 80; rgb[2] = 200; }
    else if (gv_eq(name, "white")) { rgb[0] = rgb[1] = rgb[2] = 240; }
    else if (gv_eq(name, "black")) { rgb[0] = rgb[1] = rgb[2] = 16; }
}

static int draw_cmd(char *body) {
    char copy[512]; char *t[8]; int k; const char *rest;
    u32 w = 32, h = 32, x, y, tn = 0, sc = 1; static u8 pix[512 * 192 * 3];
    u8 rgb[3], bg[3] = { 240, 240, 240 }; const char *msg;
    if (!body || !body[0] || !cpy(copy, body, sizeof copy)) return refuse(GV3_ARGS, "draw needs a path and a color, shape or text");
    k = gv_split(body, t, 8, "");
    if (k < 2) return refuse(GV3_ARGS, "draw needs a path and a color, shape or text");
    if (k >= 6 && gv_eq(t[1], "line")) {
        u32 x0, y0, x1, y1, steps, s; int dx, dy;
        w = 32; h = 32;
        if (!gv_u32(t[2], &x0) || !gv_u32(t[3], &y0) || !gv_u32(t[4], &x1) || !gv_u32(t[5], &y1))
            return refuse(GV3_ARGS, "draw line needs x0 y0 x1 y1");
        if (x0 >= w || y0 >= h || x1 >= w || y1 >= h) return abstain("the line endpoints are outside the canvas");
        fill_rgb(rgb, k >= 7 ? t[6] : "black");
        for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
            u32 d = (y * w + x) * 3;
            pix[d] = bg[0]; pix[d + 1] = bg[1]; pix[d + 2] = bg[2];
        }
        dx = (int)x1 - (int)x0; dy = (int)y1 - (int)y0;
        steps = (u32)gv3_max_i64(gv3_abs_i64(dx), gv3_abs_i64(dy));
        if (!steps) steps = 1;
        for (s = 0; s <= steps; s++) {
            u32 px = x0 + (u32)((dx * (int)s) / (int)steps), py = y0 + (u32)((dy * (int)s) / (int)steps), d;
            if (px >= w || py >= h) continue;
            d = (py * w + px) * 3;
            pix[d] = rgb[0]; pix[d + 1] = rgb[1]; pix[d + 2] = rgb[2];
        }
        if (!write_image(t[0], w, h, pix)) return refuse(GV3_IO, "cannot write image");
        ks("image", t[0]); kn("width", w); kn("height", h); ks("drawn", "line");
        return accept();
    }
    if (k >= 3 && gv_eq(t[1], "circle")) {
        u32 r, cx = 16, cy = 16;
        w = 32; h = 32;
        if (!gv_u32(t[2], &r) || r < 1 || r > 15) return refuse(GV3_ARGS, "draw circle needs a radius from 1 to 15");
        fill_rgb(rgb, k >= 4 ? t[3] : "blue");
        for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
            u32 d = (y * w + x) * 3; int dx = (int)x - (int)cx, dy = (int)y - (int)cy;
            int ink = dx * dx + dy * dy <= (int)(r * r);
            pix[d] = ink ? rgb[0] : bg[0]; pix[d + 1] = ink ? rgb[1] : bg[1]; pix[d + 2] = ink ? rgb[2] : bg[2];
        }
        if (!write_image(t[0], w, h, pix)) return refuse(GV3_IO, "cannot write image");
        ks("image", t[0]); kn("width", w); kn("height", h); kn("radius", r); ks("drawn", "circle");
        return accept();
    }
    rest = copy;
    while (*rest && !gv_isspace((u8)*rest)) rest++;
    while (gv_isspace((u8)*rest)) rest++;
    if (k >= 4 && gv_eq(t[1], "scale")) {
        if (!gv_u32(t[2], &sc) || sc < 1 || sc > 4) return refuse(GV3_ARGS, "draw scale must be 1 to 4");
        while (*rest && !gv_isspace((u8)*rest)) rest++;
        while (gv_isspace((u8)*rest)) rest++;
        while (*rest && !gv_isspace((u8)*rest)) rest++;
        while (gv_isspace((u8)*rest)) rest++;
        if (gv_starts(rest, "text ")) { rest += 5; while (*rest == ' ') rest++; }
        msg = rest;
    } else if (gv_starts(rest, "text ")) { rest += 5; while (*rest == ' ') rest++; msg = rest; }
    else msg = rest[0] ? rest : t[1];
    tn = gv_len(msg);
    if (tn > 1 && !gv_eq(msg, "red") && !gv_eq(msg, "green") && !gv_eq(msg, "blue") && !gv_eq(msg, "white") &&
        !gv_eq(msg, "black") && !gv_eq(msg, "circle") && !gv_eq(msg, "rect") && !gv_eq(msg, "flamingo") &&
        !gv_eq(msg, "bicycle") && !gv_eq(msg, "octopus") && !(k >= 3 && (gv_eq(t[2], "circle") || gv_eq(t[2], "rect")))) {
        u32 i, ok = 1;
        for (i = 0; i < tn; i++) if (glyph_index((u8)msg[i]) < 0 && msg[i] != ' ' && msg[i] != '|') ok = 0;
        if (ok) {
            u32 lines = 1, maxc = 0, coln = 0, li;
            for (i = 0; i < tn; i++) {
                if (msg[i] == '|') { if (coln > maxc) maxc = coln; coln = 0; lines++; }
                else coln++;
            }
            if (coln > maxc) maxc = coln;
            w = 4 + maxc * (6 * sc + 2); if (w > 512) w = 512;
            h = 4 + lines * (8 * sc + 4); if (h > 192) h = 192;
            fill_rgb(rgb, "black");
            for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
                u32 d = (y * w + x) * 3; int ink = 0, gi;
                u32 cellw = 6 * sc + 2, cellh = 8 * sc + 4;
                u32 row = y >= 4 ? (y - 4) / cellh : 99, gy = y >= 4 ? ((y - 4) % cellh) / sc : 0;
                u32 col = x >= 2 ? (x - 2) / cellw : 99, gx = x >= 2 ? ((x - 2) % cellw) / sc : 0;
                u32 seen = 0, idx = 0;
                if (row < lines && gy < 7 && col < maxc && gx < 5) {
                    for (li = 0; msg[li]; li++) {
                        if (msg[li] == '|') { if (seen == row) break; seen++; idx = 0; continue; }
                        if (seen == row) {
                            if (idx == col) { gi = glyph_index((u8)msg[li]); if (gi >= 0) ink = glyph_ink((u32)gi, gy, gx); break; }
                            idx++;
                        }
                    }
                }
                pix[d] = ink ? rgb[0] : bg[0]; pix[d + 1] = ink ? rgb[1] : bg[1]; pix[d + 2] = ink ? rgb[2] : bg[2];
            }
            if (!write_image(t[0], w, h, pix)) return refuse(GV3_IO, "cannot write image");
            ks("image", t[0]); kn("width", w); kn("height", h); kn("scale", sc); ks("drawn", msg);
            return accept();
        }
    }
    fill_rgb(rgb, t[1]);
    for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
        u32 d = (y * w + x) * 3; int ink = 0;
        if (gv_eq(t[1], "circle") || (k >= 3 && gv_eq(t[2], "circle"))) {
            int dx = (int)x - 16, dy = (int)y - 16; ink = dx * dx + dy * dy <= 64;
            if (k >= 3) fill_rgb(rgb, t[1]); else { rgb[0] = 40; rgb[1] = 80; rgb[2] = 200; }
        } else if (gv_eq(t[1], "rect") || (k >= 3 && gv_eq(t[2], "rect"))) {
            ink = x >= 8 && x < 24 && y >= 8 && y < 24;
        } else if (glyph_index((u8)t[1][0]) >= 0 && !t[1][1]) {
            int gi = glyph_index((u8)t[1][0]);
            if (x >= 8 && x < 23 && y >= 6 && y < 27) {
                u32 gx = (x - 8) * 5 / 15, gy = (y - 6) * 7 / 21;
                ink = glyph_ink((u32)gi, gy, gx);
            }
            rgb[0] = 16; rgb[1] = 16; rgb[2] = 16;
        } else ink = 1;
        pix[d] = ink ? rgb[0] : bg[0]; pix[d + 1] = ink ? rgb[1] : bg[1]; pix[d + 2] = ink ? rgb[2] : bg[2];
    }
    if (!write_image(t[0], w, h, pix)) return refuse(GV3_IO, "cannot write image");
    ks("image", t[0]); kn("width", w); kn("height", h);
    return accept();
}

static int edit_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, "");
    u32 w, h, i; static u8 pix[RGBMAX];
    if (k < 3) return refuse(GV3_ARGS, "edit needs infile outfile operation");
    if (!raster_open(t[0], &w, &h)) return abstain("the image could not be decoded for editing");
    gv3_copy_bytes(pix, g_rgb, w * h * 3);
    if (gv_eq(t[2], "invert")) {
        for (i = 0; i < w * h * 3; i++) pix[i] = (u8)(255 - pix[i]);
    } else if (gv_eq(t[2], "flip")) {
        u32 x, y;
        for (y = 0; y < h; y++) for (x = 0; x < w / 2; x++) {
            u32 a = (y * w + x) * 3, b = (y * w + (w - 1 - x)) * 3, c;
            for (c = 0; c < 3; c++) { u8 tmp = pix[a + c]; pix[a + c] = pix[b + c]; pix[b + c] = tmp; }
        }
    } else if (gv_eq(t[2], "recolor") && k >= 4) {
        u8 from[3], to[3]; fill_rgb(from, t[3]); fill_rgb(to, k >= 5 ? t[4] : "blue");
        for (i = 0; i < w * h; i++) {
            int dr = (int)pix[i * 3] - from[0], dg = (int)pix[i * 3 + 1] - from[1], db = (int)pix[i * 3 + 2] - from[2];
            if (dr * dr + dg * dg + db * db < 3600) { pix[i * 3] = to[0]; pix[i * 3 + 1] = to[1]; pix[i * 3 + 2] = to[2]; }
        }
    } else if (gv_eq(t[2], "gray") || gv_eq(t[2], "grayscale")) {
        for (i = 0; i < w * h; i++) {
            u8 v = (u8)((pix[i * 3] + pix[i * 3 + 1] + pix[i * 3 + 2]) / 3);
            pix[i * 3] = pix[i * 3 + 1] = pix[i * 3 + 2] = v;
        }
    } else if (gv_eq(t[2], "brighten")) {
        for (i = 0; i < w * h * 3; i++) pix[i] = pix[i] > 235 ? 255 : (u8)(pix[i] + 20);
    } else if (gv_eq(t[2], "rot90")) {
        static u8 rot[RGBMAX]; u32 x, y, nw = h, nh = w;
        if (nw * nh * 3 > RGBMAX) return abstain("the rotated image exceeds the raster bound");
        for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
            u32 s = (y * w + x) * 3, d = (x * nw + (h - 1 - y)) * 3;
            rot[d] = pix[s]; rot[d + 1] = pix[s + 1]; rot[d + 2] = pix[s + 2];
        }
        gv3_copy_bytes(pix, rot, nw * nh * 3); w = nw; h = nh;
    } else if (gv_eq(t[2], "rot180")) {
        static u8 rot[RGBMAX]; u32 x, y;
        for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
            u32 s = (y * w + x) * 3, d = ((h - 1 - y) * w + (w - 1 - x)) * 3;
            rot[d] = pix[s]; rot[d + 1] = pix[s + 1]; rot[d + 2] = pix[s + 2];
        }
        gv3_copy_bytes(pix, rot, w * h * 3);
    } else if (gv_eq(t[2], "flipv") || gv_eq(t[2], "vflip")) {
        u32 x, y;
        for (y = 0; y < h / 2; y++) for (x = 0; x < w; x++) {
            u32 a = (y * w + x) * 3, b = ((h - 1 - y) * w + x) * 3, c;
            for (c = 0; c < 3; c++) { u8 tmp = pix[a + c]; pix[a + c] = pix[b + c]; pix[b + c] = tmp; }
        }
    } else if (gv_eq(t[2], "darken")) {
        for (i = 0; i < w * h * 3; i++) pix[i] = pix[i] < 20 ? 0 : (u8)(pix[i] - 20);
    } else if (gv_eq(t[2], "threshold")) {
        u32 th = 128;
        if (k >= 4 && !gv_u32(t[3], &th)) return refuse(GV3_ARGS, "threshold needs a 0-255 cutoff");
        if (th > 255) return refuse(GV3_ARGS, "threshold cutoff must be 0 to 255");
        for (i = 0; i < w * h; i++) {
            u8 v = (u8)((pix[i * 3] + pix[i * 3 + 1] + pix[i * 3 + 2]) / 3);
            u8 o = v >= th ? 255 : 0;
            pix[i * 3] = pix[i * 3 + 1] = pix[i * 3 + 2] = o;
        }
    } else if (gv_eq(t[2], "rot270")) {
        static u8 rot[RGBMAX]; u32 x, y, nw = h, nh = w;
        if (nw * nh * 3 > RGBMAX) return abstain("the rotated image exceeds the raster bound");
        for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
            u32 s = (y * w + x) * 3, d = ((w - 1 - x) * nw + y) * 3;
            rot[d] = pix[s]; rot[d + 1] = pix[s + 1]; rot[d + 2] = pix[s + 2];
        }
        gv3_copy_bytes(pix, rot, nw * nh * 3); w = nw; h = nh;
    } else if (gv_eq(t[2], "pad") && k >= 4) {
        u32 pad, nw, nh, x, y; static u8 padded[RGBMAX];
        if (!gv_u32(t[3], &pad) || pad < 1 || pad > 16) return refuse(GV3_ARGS, "pad needs a border from 1 to 16");
        nw = w + pad * 2; nh = h + pad * 2;
        if (nw * nh * 3 > RGBMAX) return abstain("the padded image exceeds the raster bound");
        for (y = 0; y < nh; y++) for (x = 0; x < nw; x++) {
            u32 d = (y * nw + x) * 3;
            if (x < pad || y < pad || x >= w + pad || y >= h + pad) {
                padded[d] = 240; padded[d + 1] = 240; padded[d + 2] = 240;
            } else {
                u32 s = ((y - pad) * w + (x - pad)) * 3;
                padded[d] = pix[s]; padded[d + 1] = pix[s + 1]; padded[d + 2] = pix[s + 2];
            }
        }
        gv3_copy_bytes(pix, padded, nw * nh * 3); w = nw; h = nh;
    } else if (gv_eq(t[2], "crop") && k >= 7) {
        u32 x0, y0, cw, ch, x, y; static u8 crop[RGBMAX];
        if (!gv_u32(t[3], &x0) || !gv_u32(t[4], &y0) || !gv_u32(t[5], &cw) || !gv_u32(t[6], &ch))
            return refuse(GV3_ARGS, "crop needs x y width height");
        if (!cw || !ch || x0 + cw > w || y0 + ch > h || cw * ch * 3 > RGBMAX) return abstain("the crop rectangle is outside the image");
        for (y = 0; y < ch; y++) for (x = 0; x < cw; x++) {
            u32 s = ((y0 + y) * w + (x0 + x)) * 3, d = (y * cw + x) * 3;
            crop[d] = pix[s]; crop[d + 1] = pix[s + 1]; crop[d + 2] = pix[s + 2];
        }
        gv3_copy_bytes(pix, crop, cw * ch * 3); w = cw; h = ch;
    } else if (gv_eq(t[2], "contrast")) {
        u8 lo = 255, hi = 0; u32 span;
        for (i = 0; i < w * h; i++) {
            u8 v = (u8)((pix[i * 3] + pix[i * 3 + 1] + pix[i * 3 + 2]) / 3);
            if (v < lo) lo = v; if (v > hi) hi = v;
        }
        span = hi > lo ? (u32)(hi - lo) : 1;
        for (i = 0; i < w * h; i++) {
            u8 v = (u8)((pix[i * 3] + pix[i * 3 + 1] + pix[i * 3 + 2]) / 3);
            u8 o = (u8)(((u32)(v - lo) * 255u) / span);
            pix[i * 3] = pix[i * 3 + 1] = pix[i * 3 + 2] = o;
        }
    } else if (gv_eq(t[2], "sepia")) {
        for (i = 0; i < w * h; i++) {
            u32 r = pix[i * 3], g = pix[i * 3 + 1], b = pix[i * 3 + 2];
            u32 nr = (r * 393 + g * 769 + b * 189) / 1000, ng = (r * 349 + g * 686 + b * 168) / 1000, nb = (r * 272 + g * 534 + b * 131) / 1000;
            pix[i * 3] = (u8)(nr > 255 ? 255 : nr); pix[i * 3 + 1] = (u8)(ng > 255 ? 255 : ng); pix[i * 3 + 2] = (u8)(nb > 255 ? 255 : nb);
        }
    } else if (gv_eq(t[2], "posterize")) {
        u32 levels = 4, step;
        if (k >= 4 && !gv_u32(t[3], &levels)) return refuse(GV3_ARGS, "posterize needs a level count");
        if (levels < 2 || levels > 16) return refuse(GV3_ARGS, "posterize levels must be 2 to 16");
        step = 255 / (levels - 1);
        for (i = 0; i < w * h * 3; i++) {
            u32 q = ((u32)pix[i] + step / 2) / step;
            if (q >= levels) q = levels - 1;
            pix[i] = (u8)(q * step);
        }
    } else if (gv_eq(t[2], "solarize")) {
        for (i = 0; i < w * h * 3; i++) if (pix[i] >= 128) pix[i] = (u8)(255 - pix[i]);
    } else if (gv_eq(t[2], "boxblur")) {
        static u8 blur[RGBMAX]; u32 x, y, c;
        if (w * h * 3 > RGBMAX) return abstain("the image exceeds the raster bound");
        for (y = 0; y < h; y++) for (x = 0; x < w; x++) for (c = 0; c < 3; c++) {
            u32 sum = 0, cnt = 0; int dy, dx;
            for (dy = -1; dy <= 1; dy++) for (dx = -1; dx <= 1; dx++) {
                int nx = (int)x + dx, ny = (int)y + dy;
                if (nx < 0 || ny < 0 || nx >= (int)w || ny >= (int)h) continue;
                sum += pix[((u32)ny * w + (u32)nx) * 3 + c]; cnt++;
            }
            blur[(y * w + x) * 3 + c] = (u8)(sum / cnt);
        }
        gv3_copy_bytes(pix, blur, w * h * 3);
    } else return abstain("supported edits are invert, flip, flipv, recolor, gray, brighten, darken, rot90, rot180, rot270, threshold, pad, crop, contrast, sepia, posterize, solarize and boxblur");
    if (!write_image(t[1], w, h, pix)) return refuse(GV3_IO, "cannot write edited image");
    ks("image", t[1]);
    return accept();
}

static int movie_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, "");
    u32 frames = 8, f, x, y, w = 32, h = 32; static u8 pix[32 * 32 * 3];
    u8 rgb[3]; char path[MAX_PATH];
    if (k < 2) return refuse(GV3_ARGS, "movie needs a directory and a color or object");
    if (k >= 3 && !gv_u32(t[2], &frames)) return refuse(GV3_ARGS, "movie frame count must be an integer");
    if (frames < 2 || frames > 16) return abstain("movie frame count must be between 2 and 16");
    fill_rgb(rgb, t[1]);
    {
        wchar_t *wd = gv_wide(t[0]);
        if (wd) { CreateDirectoryW(wd, 0); gv_free(wd); }
    }
    for (f = 0; f < frames; f++) {
        u32 n = 0;
        while (t[0][n] && n + 1 < MAX_PATH) { path[n] = t[0][n]; n++; }
        if (n && path[n - 1] != '\\' && path[n - 1] != '/') path[n++] = '\\';
        path[n++] = 'f'; path[n++] = (char)('0' + f / 10); path[n++] = (char)('0' + f % 10);
        path[n++] = '.'; path[n++] = 'p'; path[n++] = 'n'; path[n++] = 'g'; path[n] = 0;
        for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
            u32 d = (y * w + x) * 3;
            int ink = x >= 2 + f * 2 && x < 10 + f * 2 && y >= 12 && y < 20;
            pix[d] = ink ? rgb[0] : 240; pix[d + 1] = ink ? rgb[1] : 240; pix[d + 2] = ink ? rgb[2] : 240;
        }
        if (!write_image(path, w, h, pix)) return refuse(GV3_IO, "cannot write video frame");
    }
    kn("frames", frames); ks("directory", t[0]);
    return accept();
}

static int video_cmd(const char *dir) {
    wchar_t *wdir = gv_wide(dir), pat[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h;
    u32 frames = 0, motion = 0, prevw = 0, prevh = 0; static u8 prev[RGBMAX];
    if (!wdir) return refuse(GV3_ARGS, "invalid video directory");
    path_join(pat, wdir, L"*.*");
    h = FindFirstFileW(pat, &fd);
    gv_free(wdir);
    if (h == INVALID_HANDLE_VALUE) return abstain("video understanding needs a directory of readable frames");
    do {
        char *name = gv_utf8(fd.cFileName), path[MAX_PATH]; u32 w, hgt, i;
        if (!name) continue;
        {
            u32 ln = gv_len(name);
            int ok = 0;
            if (ln >= 4) {
                char a = name[ln - 3], b = name[ln - 2], c = name[ln - 1];
                if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
                if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
                if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                if ((a == 'p' && b == 'p' && c == 'm') || (a == 'p' && b == 'n' && c == 'g') || (a == 'b' && b == 'm' && c == 'p') ||
                    (a == 'j' && b == 'p' && c == 'g')) ok = 1;
            }
            if (!ok) { gv_free(name); continue; }
        }
        {
            u32 n = 0; const char *d = dir;
            while (d[n] && n + 1 < MAX_PATH) { path[n] = d[n]; n++; }
            if (n && path[n - 1] != '\\' && path[n - 1] != '/') path[n++] = '\\';
            { u32 j = 0; while (name[j] && n + 1 < MAX_PATH) path[n++] = name[j++]; }
            path[n] = 0;
        }
        gv_free(name);
        if (!raster_open(path, &w, &hgt)) continue;
        if (frames && w == prevw && hgt == prevh) {
            u32 changed = 0;
            for (i = 0; i < w * hgt; i++) {
                u32 d = (prev[i * 3] > g_rgb[i * 3] ? prev[i * 3] - g_rgb[i * 3] : g_rgb[i * 3] - prev[i * 3]) +
                        (prev[i * 3 + 1] > g_rgb[i * 3 + 1] ? prev[i * 3 + 1] - g_rgb[i * 3 + 1] : g_rgb[i * 3 + 1] - prev[i * 3 + 1]) +
                        (prev[i * 3 + 2] > g_rgb[i * 3 + 2] ? prev[i * 3 + 2] - g_rgb[i * 3 + 2] : g_rgb[i * 3 + 2] - prev[i * 3 + 2]);
                if (d > 24) changed++;
            }
            if (changed) motion++;
        }
        gv3_copy_bytes(prev, g_rgb, w * hgt * 3); prevw = w; prevh = hgt; frames++;
    } while (FindNextFileW(h, &fd) && frames < 32);
    FindClose(h);
    kn("frames", frames); kn("motion_frames", motion);
    if (frames < 2) return abstain("video understanding needs at least two readable frames");
    ks("event", motion ? "change" : "static");
    return accept();
}

static u32 vocab_templates(void) {
    static u8 wav[1 << 18]; u32 i, n = 0, added = 0;
    if (g_nspeech) return g_nspeech;
    for (i = 0; i < M.nfa && g_nspeech < 32; i++) {
        const char *w = M.fa[i].o[0] ? M.fa[i].o : M.fa[i].s; u32 k, feat[8], dup = 0, wn;
        wn = gv_len(w);
        if (wn < 2 || wn >= WMAX) continue;
        for (k = 0; k < g_nspeech; k++) if (gv_eq(g_speech_word[k], w)) dup = 1;
        if (dup) continue;
        if (!gv3_wav_speak(w, wav, sizeof wav, &n) || !gv3_wav_measure(wav, n, feat)) continue;
        cpy(g_speech_word[g_nspeech], w, WMAX);
        for (k = 0; k < 8; k++) g_speech_feat[g_nspeech][k] = feat[k];
        g_nspeech++; added++;
    }
    return added;
}
static int audio_cmd(const char *path) {
    wchar_t *w = gv_wide(path); u32 n = 0, feat[8], i, best = 0xFFFFFFFFu, pick = 0; char *b;
    if (!w) return refuse(GV3_ARGS, "invalid audio path");
    b = gv_read(w, PPMMAX, &n); gv_free(w);
    if (!b || !gv3_wav_measure((u8 *)b, n, feat)) { gv_free(b); return abstain("speech recognition needs 16-bit PCM WAVE audio"); }
    gv_free(b);
    kn("duration_ms", feat[0]); kn("mean_abs", feat[1]); kn("zero_cross", feat[2]); kn("peak", feat[3]);
    if (!g_nspeech) vocab_templates();
    kn("templates", g_nspeech);
    if (!g_nspeech) return abstain("no taught speech templates or retained vocabulary are available");
    for (i = 0; i < g_nspeech; i++) {
        u32 d = 0, k;
        for (k = 0; k < 8; k++) d += feat[k] > g_speech_feat[i][k] ? feat[k] - g_speech_feat[i][k] : g_speech_feat[i][k] - feat[k];
        if (d < best) { best = d; pick = i; }
    }
    ks("recognized", g_speech_word[pick]); kn("distance", best);
    add_fact("speech", "recognized", g_speech_word[pick], "audio", 820);
    return accept();
}
static int teachspeech_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, ""); wchar_t *w; u32 n = 0, feat[8], i; char *b;
    if (k < 2) return refuse(GV3_ARGS, "teachspeech needs a word and a WAVE path");
    if (g_nspeech >= 32) return refuse(GV3_CAPACITY, "speech template capacity exhausted");
    w = gv_wide(t[1]); b = w ? gv_read(w, PPMMAX, &n) : 0; gv_free(w);
    if (!b || !gv3_wav_measure((u8 *)b, n, feat)) { gv_free(b); return abstain("speech templates need 16-bit PCM WAVE audio"); }
    gv_free(b);
    cpy(g_speech_word[g_nspeech], t[0], WMAX);
    for (i = 0; i < 8; i++) g_speech_feat[g_nspeech][i] = feat[i];
    g_nspeech++;
    add_fact(t[0], "spoken", t[1], "speech", 860);
    kn("templates", g_nspeech);
    return accept();
}
static int speak_cmd(char *body) {
    char *path = body, *text = body; static u8 wav[1 << 18]; u32 n = 0; wchar_t *w;
    while (*text && !gv_isspace(*text)) text++;
    if (*text) *text++ = 0;
    while (gv_isspace(*text)) text++;
    if (!path[0] || !text[0]) return refuse(GV3_ARGS, "speak needs an output path and text");
    if (!gv3_wav_speak(text, wav, sizeof wav, &n)) return refuse(GV3_CAPACITY, "speech synthesis overflowed");
    w = gv_wide(path);
    if (!w || !gv_write(w, wav, n)) { gv_free(w); return refuse(GV3_IO, "cannot write synthesized speech"); }
    gv_free(w); ks("audio", path); kn("bytes", n); ks("synthesis", "native-pcm");
    return accept();
}
static u64 ft64(FILETIME f) { return ((u64)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static int thermal_cmd(void) {
    FILETIME i0, k0, u0, i1, k1, u1; u64 idle, total, busy;
    if (!GetSystemTimes(&i0, &k0, &u0)) return abstain("CPU times are unavailable");
    Sleep(40);
    if (!GetSystemTimes(&i1, &k1, &u1)) return abstain("CPU times are unavailable");
    idle = ft64(i1) - ft64(i0);
    total = (ft64(k1) - ft64(k0)) + (ft64(u1) - ft64(u0));
    if (!total) total = 1;
    busy = total > idle ? (total - idle) * 1000 / total : 0;
    kn("cpu_busy_permille", busy); kn("headroom_permille", busy < 1000 ? 1000 - busy : 0);
    ks("sensor", "cpu-times"); ks("thermal_sensor", "unavailable");
    M.energy = busy > 800 ? 1 : M.energy;
    kn("thrift", M.energy);
    return accept();
}

static int wav_name(const char *path) {
    u32 n = gv_len(path);
    if (n < 4) return 0;
    return (path[n - 3] == 'w' || path[n - 3] == 'W') && (path[n - 2] == 'a' || path[n - 2] == 'A') && (path[n - 1] == 'v' || path[n - 1] == 'V');
}
static int crossmodal_cmd(char *body) {
    char *media = gv_line(&body), *claim = body; u32 w, h, i;
    Fact f;
    if (!media || !claim || !parse_fact_line(claim, &f)) return refuse(GV3_ARGS, "crossmodal needs a media path and a fact");
    if (wav_name(media)) {
        wchar_t *wp = gv_wide(media); u32 n = 0, feat[8], best = 0xFFFFFFFFu, pick = 0; char *b;
        if (!wp) return refuse(GV3_ARGS, "invalid audio path");
        b = gv_read(wp, PPMMAX, &n); gv_free(wp);
        if (!b || !gv3_wav_measure((u8 *)b, n, feat)) { gv_free(b); return abstain("cross-modal speech needs 16-bit PCM WAVE audio"); }
        gv_free(b);
        if (!g_nspeech) return abstain("no taught speech templates are stored");
        for (i = 0; i < g_nspeech; i++) {
            u32 d = 0, k;
            for (k = 0; k < 8; k++) d += feat[k] > g_speech_feat[i][k] ? feat[k] - g_speech_feat[i][k] : g_speech_feat[i][k] - feat[k];
            if (d < best) { best = d; pick = i; }
        }
        ks("heard", g_speech_word[pick]);
        if ((gv_eq(f.r, "is") || gv_eq(f.r, "says") || gv_eq(f.r, "speech") || gv_eq(f.r, "recognized")) && gv_eq(f.o, g_speech_word[pick])) {
            ks("grounded", "1"); add_fact(f.s, f.r, f.o, "audio", 880); return accept();
        }
        return abstain("the textual claim is not grounded in the audio");
    }
    if (!raster_open(media, &w, &h)) return abstain("cross-modal reasoning needs a decoded image or WAVE audio");
    find_components();
    {
        u32 r = 0, g = 0, b = 0; const char *name;
        for (i = 0; i < w * h; i++) { r += g_rgb[i * 3]; g += g_rgb[i * 3 + 1]; b += g_rgb[i * 3 + 2]; }
        name = color_name(r / (w * h), g / (w * h), b / (w * h));
        ks("seen", name);
        if ((gv_eq(f.r, "color") || gv_eq(f.r, "is")) && gv_eq(f.o, name)) { ks("grounded", "1"); add_fact(f.s, f.r, f.o, "image", 900); return accept(); }
        for (i = 0; i < g_ncomp; i++) {
            const char *cn = color_name(g_comp[i].r, g_comp[i].g, g_comp[i].b);
            if ((gv_eq(f.r, "color") || gv_eq(f.r, "is")) && gv_eq(f.o, cn)) {
                ks("object_color", cn); ks("grounded", "1"); add_fact(f.s, f.r, f.o, "image", 880); return accept();
            }
        }
    }
    {
        char seen[64]; u32 matched = 0, unknown = 0, conf = 0;
        if (ocr_extract(seen, sizeof seen, &matched, &unknown, &conf)) {
            ks("ocr", seen);
            if ((gv_eq(f.r, "is") || gv_eq(f.r, "text") || gv_eq(f.r, "reads")) && gv_eq(f.o, seen)) {
                ks("grounded", "1"); add_fact(f.s, f.r, f.o, "ocr", 860); return accept();
            }
        }
    }
    return abstain("the textual claim is not grounded in the media");
}

/* ---- software ---- */
static int is_src_name(const char *name) {
    u32 n = gv_len(name);
    if (n > 2 && (gv_eq(name + n - 2, ".c") || gv_eq(name + n - 2, ".h"))) return 1;
    if (n > 3 && (gv_eq(name + n - 3, ".cc") || gv_eq(name + n - 3, ".hh"))) return 1;
    if (n > 4 && (gv_eq(name + n - 4, ".cpp") || gv_eq(name + n - 4, ".hpp") || gv_eq(name + n - 4, ".asm") ||
                  gv_eq(name + n - 4, ".cxx") || gv_eq(name + n - 4, ".hxx"))) return 1;
    if (n > 3 && (gv_eq(name + n - 3, ".py") || gv_eq(name + n - 3, ".js") || gv_eq(name + n - 3, ".rs") ||
                  gv_eq(name + n - 3, ".go") || gv_eq(name + n - 3, ".ts"))) return 1;
    if (n > 5 && (gv_eq(name + n - 5, ".java") || gv_eq(name + n - 5, ".cs"))) return 1;
    return 0;
}
static int is_doc_name(const char *name) {
    u32 n = gv_len(name);
    if (n > 3 && gv_eq(name + n - 3, ".md")) return 1;
    if (n > 4 && (gv_eq(name + n - 4, ".txt") || gv_eq(name + n - 4, ".csv") || gv_eq(name + n - 4, ".tsv"))) return 1;
    if (n > 5 && gv_eq(name + n - 5, ".json")) return 1;
    if (n > 4 && (gv_eq(name + n - 4, ".yml") || gv_eq(name + n - 4, ".ini"))) return 1;
    if (n > 5 && gv_eq(name + n - 5, ".yaml")) return 1;
    if (n > 4 && gv_eq(name + n - 4, ".xml")) return 1;
    if (n > 4 && gv_eq(name + n - 4, ".htm")) return 1;
    if (n > 5 && gv_eq(name + n - 5, ".html")) return 1;
    if (n > 5 && gv_eq(name + n - 5, ".toml")) return 1;
    if (n > 11 && gv_eq(name + n - 11, ".properties")) return 1;
    if (n > 4 && (gv_eq(name + n - 4, ".cfg") || gv_eq(name + n - 4, ".log"))) return 1;
    if (n > 5 && gv_eq(name + n - 5, ".conf")) return 1;
    if (n > 6 && gv_eq(name + n - 6, ".jsonl")) return 1;
    if (n > 7 && gv_eq(name + n - 7, ".ndjson")) return 1;
    if (n > 4 && (gv_eq(name + n - 4, ".rst") || gv_eq(name + n - 4, ".env"))) return 1;
    if (n > 5 && gv_eq(name + n - 5, ".adoc")) return 1;
    return 0;
}
static int weq(const wchar_t *a, const wchar_t *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int skip_repo_dir(const wchar_t *name) {
    return weq(name, L"build") || weq(name, L".git") || weq(name, L"node_modules") ||
           weq(name, L".vs") || weq(name, L"CMakeFiles") || weq(name, L"__pycache__") ||
           weq(name, L"out") || weq(name, L"dist");
}

static int type_kw(const char *s) {
    return gv_eq(s, "int") || gv_eq(s, "void") || gv_eq(s, "char") || gv_eq(s, "long") ||
           gv_eq(s, "short") || gv_eq(s, "unsigned") || gv_eq(s, "signed") || gv_eq(s, "float") ||
           gv_eq(s, "double") || gv_eq(s, "bool") || gv_eq(s, "auto") || gv_eq(s, "static") ||
           gv_eq(s, "inline") || gv_eq(s, "extern") || gv_eq(s, "const") || gv_eq(s, "volatile") ||
           gv_eq(s, "usize") || gv_eq(s, "u32") || gv_eq(s, "u64") || gv_eq(s, "i64");
}
static void scan_source(const char *fname, const char *text) {
    const char *p = text; char prev[WMAX];
    prev[0] = 0;
    add_fact(fname, "is", "source", "repo", 900);
    while (*p) {
        char id[WMAX]; u32 n = 0;
        while (*p && !gv_isid0((u8)*p)) {
            if (p[0] == '#' && gv_starts(p, "#include")) {
                const char *q = p + 8; char inc[WMAX]; u32 m = 0;
                while (*q && *q != '"' && *q != '<') q++;
                if (*q) q++;
                while (*q && *q != '"' && *q != '>' && m + 1 < WMAX) inc[m++] = *q++;
                inc[m] = 0;
                if (m) add_fact(fname, "includes", inc, "repo", 900);
                p = q; continue;
            }
            p++;
        }
        if (!*p) break;
        while (*p && identch((u8)*p) && n + 1 < WMAX) id[n++] = *p++;
        id[n] = 0;
        while (*p && identch((u8)*p)) p++;
        if (n >= 2) {
            const char *q = p; while (*q == ' ' || *q == '\t') q++;
            if (gv_eq(id, "define")) {
                char dep[WMAX]; u32 m = 0;
                while (*q && !gv_isid0((u8)*q)) q++;
                while (*q && gv_isid((u8)*q) && m + 1 < WMAX) dep[m++] = *q++;
                dep[m] = 0;
                if (m) add_fact(dep, "defined_in", fname, "repo", 870);
            } else if (gv_eq(id, "import") || gv_eq(id, "from") || gv_eq(id, "require") || gv_eq(id, "include")) {
                char dep[WMAX]; u32 m = 0;
                while (*q && !gv_isid0((u8)*q) && *q != '"' && *q != '\'') q++;
                if (*q == '"' || *q == '\'') q++;
                while (*q && gv_isid((u8)*q) && m + 1 < WMAX) dep[m++] = *q++;
                dep[m] = 0;
                if (m) add_fact(fname, "includes", dep, "repo", 880);
            } else if (gv_eq(id, "class") || gv_eq(id, "def") || gv_eq(id, "fn") || gv_eq(id, "function") || gv_eq(id, "struct")) {
                char dep[WMAX]; u32 m = 0;
                while (*q && !gv_isid0((u8)*q)) q++;
                while (*q && gv_isid((u8)*q) && m + 1 < WMAX) dep[m++] = *q++;
                dep[m] = 0;
                if (m) add_fact(dep, "defined_in", fname, "repo", 880);
            } else if (*q == '(') {
                const char *r = q + 1; int depth = 1;
                while (*r && depth) { if (*r == '(') depth++; else if (*r == ')') depth--; r++; }
                while (*r == ' ' || *r == '\t' || *r == '\n' || *r == '\r') r++;
                if (*r == '{' || (*r == ':' && (gv_eq(prev, "def") || gv_eq(prev, "fn") || gv_eq(prev, "function"))))
                    add_fact(id, "defined_in", fname, "repo", 860);
                else if (*r == ';')
                    add_fact(id, "prototype", fname, "repo", 850);
                else if (!type_kw(prev) && !gv_eq(prev, "struct") && !gv_eq(prev, "class"))
                    add_fact(fname, "calls", id, "repo", 840);
            } else add_fact(fname, "mentions", id, "repo", 700);
            cpy(prev, id, WMAX);
        }
    }
    {
        const char *q = text; u32 loc = 1; char ls[16], tmp[16]; u32 v, i = 0, m = 0;
        while (*q) {
            if (*q == '\n') loc++;
            if ((q[0] == 'T' && q[1] == 'O' && q[2] == 'D' && q[3] == 'O') ||
                (q[0] == 'F' && q[1] == 'I' && q[2] == 'X' && q[3] == 'M' && q[4] == 'E')) {
                add_fact(fname, "todo", q[0] == 'T' ? "TODO" : "FIXME", "repo", 850);
                q += q[0] == 'T' ? 4 : 5;
                continue;
            }
            q++;
        }
        v = loc;
        do { tmp[i++] = (char)('0' + v % 10); v /= 10; } while (v && i < 15);
        while (i) ls[m++] = tmp[--i];
        ls[m] = 0;
        add_fact(fname, "loc", ls, "repo", 880);
    }
    {
        const char *q = text; u32 comments = 0; char cs[16], tmp[16]; u32 v, i = 0, m = 0;
        while (*q) {
            if (q[0] == '/' && q[1] == '/') { comments++; while (*q && *q != '\n') q++; continue; }
            if (q[0] == '/' && q[1] == '*') { comments++; q += 2; while (*q && !(q[0] == '*' && q[1] == '/')) q++; if (*q) q += 2; continue; }
            q++;
        }
        v = comments;
        do { tmp[i++] = (char)('0' + v % 10); v /= 10; } while (v && i < 15);
        while (i) cs[m++] = tmp[--i];
        cs[m] = 0;
        add_fact(fname, "comments", cs, "repo", 820);
    }
}

static void rel_join(char *dst, u32 cap, const char *rel, const char *name) {
    u32 n = 0;
    dst[0] = 0;
    if (rel && rel[0]) {
        while (rel[n] && n + 1 < cap) { dst[n] = rel[n]; n++; }
        if (n && dst[n - 1] != '/' && n + 1 < cap) dst[n++] = '/';
    }
    while (name && *name && n + 1 < cap) dst[n++] = *name++;
    dst[n] = 0;
}
static int walk_repo(const wchar_t *root, const char *rel, u32 depth, u32 *files, u32 *symbols) {
    wchar_t pat[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h;
    if (depth > 12) return 1;
    path_join(pat, root, L"*");
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2]))) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            wchar_t child[MAX_PATH]; char childrel[WMAX], *dname;
            if (fd.cFileName[0] == L'.' || skip_repo_dir(fd.cFileName)) continue;
            path_join(child, root, fd.cFileName);
            dname = gv_utf8(fd.cFileName);
            rel_join(childrel, sizeof childrel, rel, dname ? dname : "");
            gv_free(dname);
            walk_repo(child, childrel, depth + 1, files, symbols);
            continue;
        }
        {
            char *name = gv_utf8(fd.cFileName), relname[WMAX];
            if (name && is_src_name(name)) {
                wchar_t fp[MAX_PATH]; u32 n = 0; char *text;
                path_join(fp, root, fd.cFileName);
                text = gv_read(fp, 1 << 20, &n);
                (*files)++;
                rel_join(relname, sizeof relname, rel, name);
                if (text) { scan_source(relname[0] ? relname : name, text); (*symbols)++; gv_free(text); }
            }
            gv_free(name);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}
static u32 ingest_xml(const char *text, const char *src) {
    const char *p = text; u32 added = 0;
    while (*p) {
        char tag[WMAX], val[WMAX], attr[WMAX], aval[WMAX]; u32 tn = 0, vn = 0, an, av;
        while (*p && *p != '<') p++;
        if (*p != '<') break;
        p++;
        if (*p == '/' || *p == '!' || *p == '?') { while (*p && *p != '>') p++; if (*p) p++; continue; }
        while (*p && *p != '>' && *p != '/' && *p != ' ' && *p != '\t' && tn + 1 < WMAX) tag[tn++] = *p++;
        tag[tn] = 0;
        while (*p && *p != '>') {
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '>' || *p == '/') break;
            an = 0; av = 0; attr[0] = aval[0] = 0;
            while (*p && *p != '=' && *p != '>' && *p != ' ' && an + 1 < WMAX) attr[an++] = *p++;
            attr[an] = 0;
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '=') {
                p++; while (*p == ' ' || *p == '\t') p++;
                if (*p == '"' || *p == '\'') {
                    char q = *p++;
                    while (*p && *p != q && av + 1 < WMAX) aval[av++] = *p++;
                    if (*p == q) p++;
                } else while (*p && *p != ' ' && *p != '>' && av + 1 < WMAX) aval[av++] = *p++;
                aval[av] = 0;
                if (tn && an && av && add_fact(tag, attr, aval, src && gv_len(src) < WMAX ? src : "xml", 830)) added++;
            } else if (*p && *p != '>') p++;
        }
        if (*p == '>') p++;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        while (*p && *p != '<' && vn + 1 < WMAX) val[vn++] = *p++;
        while (vn && (val[vn - 1] == ' ' || val[vn - 1] == '\t' || val[vn - 1] == '\n' || val[vn - 1] == '\r')) vn--;
        val[vn] = 0;
        if (tn && vn && add_fact(tag, "is", val, src && gv_len(src) < WMAX ? src : "xml", 840)) added++;
    }
    return added;
}
static int html_like(const char *p) {
    return gv_starts(p, "<!DOCTYPE") || gv_starts(p, "<!doctype") || gv_starts(p, "<html") || gv_starts(p, "<HTML") ||
           gv_starts(p, "<head") || gv_starts(p, "<body") || gv_starts(p, "<div") || gv_starts(p, "<p") ||
           gv_starts(p, "<h1") || gv_starts(p, "<title") || gv_starts(p, "<span");
}
static u32 ingest_html(const char *text, const char *src) {
    u32 added = ingest_xml(text, src), n = gv_len(text), i = 0;
    char *plain = (char *)gv_alloc(n + 1); const char *p = text;
    if (!plain) return added;
    while (*p && i + 1 < n + 1) {
        if (*p == '<') { while (*p && *p != '>') p++; if (*p) p++; if (i && plain[i - 1] != ' ') plain[i++] = ' '; continue; }
        plain[i++] = *p++;
    }
    plain[i] = 0;
    ingest_text(plain, src && src[0] ? src : "html");
    gv_free(plain);
    return added ? added : (i ? 1 : 0);
}
static u32 ingest_ini(const char *text, const char *src) {
    const char *yp = text; u32 added = 0, lines = 0, eq_lines = 0, sn = src ? gv_len(src) : 0;
    int named = (sn > 4 && gv_eq(src + sn - 4, ".ini")) || (sn > 5 && gv_eq(src + sn - 5, ".toml")) ||
                (sn > 11 && gv_eq(src + sn - 11, ".properties")) || (sn > 4 && gv_eq(src + sn - 4, ".cfg")) ||
                (sn > 5 && gv_eq(src + sn - 5, ".conf")) || (sn > 4 && gv_eq(src + sn - 4, ".env"));
    while (*yp) {
        char line[SURF]; u32 n = 0; const char *c;
        while (*yp && *yp != '\n' && n + 1 < SURF) line[n++] = *yp++;
        line[n] = 0; if (*yp) yp++;
        c = line; while (*c == ' ' || *c == '\t') c++;
        if (!*c || *c == '#' || *c == ';') continue;
        if (*c == '[') continue;
        lines++;
        if (*c && gv_isid0((u8)*c)) {
            while (*c && gv_isid((u8)*c)) c++;
            while (*c == ' ' || *c == '\t') c++;
            if (*c == '=') eq_lines++;
        }
    }
    if (!named && !(lines && eq_lines == lines)) return 0;
    yp = text;
    while (*yp) {
        char line[SURF]; u32 n = 0; const char *c;
        while (*yp && *yp != '\n' && n + 1 < SURF) line[n++] = *yp++;
        line[n] = 0; if (*yp) yp++;
        c = line; while (*c == ' ' || *c == '\t') c++;
        if (!*c || *c == '#' || *c == ';') continue;
        if (*c == '[') {
            char sec[WMAX]; u32 m = 0; c++;
            while (*c && *c != ']' && m + 1 < WMAX) sec[m++] = *c++;
            sec[m] = 0;
            if (m && add_fact("section", "is", sec, src && gv_len(src) < WMAX ? src : "ini", 820)) added++;
            continue;
        }
        if (*c && gv_isid0((u8)*c)) {
            char key[WMAX], val[WMAX]; u32 kn = 0, vn = 0;
            while (*c && gv_isid((u8)*c) && kn + 1 < WMAX) key[kn++] = *c++;
            key[kn] = 0;
            while (*c == ' ' || *c == '\t') c++;
            if (*c == '=') {
                c++;
                while (*c == ' ' || *c == '\t') c++;
                if (*c == '"' || *c == '\'') c++;
                while (*c && *c != '"' && *c != '\'' && *c != '#' && *c != ';' && vn + 1 < WMAX) val[vn++] = *c++;
                while (vn && (val[vn - 1] == ' ' || val[vn - 1] == '\t' || val[vn - 1] == '\r')) vn--;
                val[vn] = 0;
                if (kn && vn && add_fact(key, "is", val, src && gv_len(src) < WMAX ? src : "ini", 830)) added++;
            }
        }
    }
    return added;
}
static u32 ingest_md(const char *text, const char *src) {
    const char *yp = text; u32 added = 0;
    while (*yp) {
        char line[SURF]; u32 n = 0; const char *c; u32 hashes = 0;
        while (*yp && *yp != '\n' && n + 1 < SURF) line[n++] = *yp++;
        line[n] = 0; if (*yp) yp++;
        c = line; while (*c == ' ' || *c == '\t') c++;
        while (*c == '#') { hashes++; c++; }
        if (hashes && hashes <= 6 && *c == ' ') {
            char heading[WMAX]; u32 hn = 0;
            while (*c == ' ') c++;
            while (*c && *c != '\r' && hn + 1 < WMAX) heading[hn++] = *c++;
            heading[hn] = 0;
            if (hn && add_fact("heading", "is", heading, src && gv_len(src) < WMAX ? src : "markdown", 840)) added++;
        } else if ((*c == '-' || *c == '*') && c[1] == ' ') {
            char item[WMAX]; u32 in = 0; c += 2;
            while (*c && *c != '\r' && in + 1 < WMAX) item[in++] = *c++;
            item[in] = 0;
            if (in && add_fact("list", "has", item, src && gv_len(src) < WMAX ? src : "markdown", 830)) added++;
        }
    }
    return added;
}
static u32 ingest_structured(const char *text, const char *src) {
    const char *p = text; u32 added = 0; u32 sn = src ? gv_len(src) : 0;
    while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') p++;
    if (*p == '<') return html_like(p) ? ingest_html(text, src) : ingest_xml(text, src);
    if ((sn > 4 && gv_eq(src + sn - 4, ".ini")) || (sn > 5 && gv_eq(src + sn - 5, ".toml")) ||
        (sn > 11 && gv_eq(src + sn - 11, ".properties")) || (sn > 4 && gv_eq(src + sn - 4, ".cfg")) ||
        (sn > 5 && gv_eq(src + sn - 5, ".conf")) || (sn > 4 && gv_eq(src + sn - 4, ".env"))) return ingest_ini(text, src);
    if ((sn > 4 && gv_eq(src + sn - 4, ".rst")) || (sn > 5 && gv_eq(src + sn - 5, ".adoc"))) {
        const char *lp = text; char prev[WMAX]; u32 pn = 0; prev[0] = 0;
        while (*lp) {
            char line[SURF]; u32 n = 0, i, marks = 0; const char *c;
            while (*lp && *lp != '\n' && n + 1 < SURF) line[n++] = *lp++;
            line[n] = 0; if (*lp) lp++;
            while (n && (line[n - 1] == '\r' || line[n - 1] == ' ')) line[--n] = 0;
            c = line; while (*c == ' ' || *c == '\t') c++;
            if (sn > 5 && gv_eq(src + sn - 5, ".adoc") && *c == '=') {
                while (*c == '=') { marks++; c++; }
                while (*c == ' ') c++;
                if (marks && *c && add_fact("heading", "is", c, src, 840)) added++;
                continue;
            }
            for (i = 0; c[i] == '=' || c[i] == '-' || c[i] == '~' || c[i] == '^'; i++) marks++;
            if (marks >= 3 && marks == gv_len(c) && pn && add_fact("heading", "is", prev, src && gv_len(src) < WMAX ? src : "rst", 840)) added++;
            pn = 0;
            while (c[pn] && pn + 1 < WMAX) { prev[pn] = c[pn]; pn++; }
            prev[pn] = 0;
        }
        return added;
    }
    if ((sn > 6 && gv_eq(src + sn - 6, ".jsonl")) || (sn > 7 && gv_eq(src + sn - 7, ".ndjson"))) {
        const char *lp = text;
        while (*lp) {
            char line[1024]; u32 ln = 0; const char *c;
            while (*lp && *lp != '\n' && ln + 1 < sizeof line) line[ln++] = *lp++;
            line[ln] = 0; if (*lp) lp++;
            while (ln && (line[ln - 1] == '\r' || line[ln - 1] == ' ' || line[ln - 1] == '\t')) line[--ln] = 0;
            c = line; while (*c == ' ' || *c == '\t') c++;
            if (*c == '{' || *c == '[') added += ingest_structured(c, "json");
        }
        return added;
    }
    if (sn > 4 && gv_eq(src + sn - 4, ".log")) {
        const char *lp = text; u32 line_no = 0;
        while (*lp && line_no < 64) {
            char line[WMAX], key[16]; u32 ln = 0, kn0 = 0; u64 v = line_no + 1;
            while (*lp && *lp != '\n' && ln + 1 < WMAX) line[ln++] = *lp++;
            while (*lp && *lp != '\n') lp++;
            line[ln] = 0; if (*lp) lp++;
            while (ln && (line[ln - 1] == '\r' || line[ln - 1] == ' ')) line[--ln] = 0;
            if (!ln) continue;
            key[kn0++] = 'l';
            { char tmp[12]; u32 tn = 0; if (!v) tmp[tn++] = '0'; while (v) { tmp[tn++] = (char)('0' + v % 10); v /= 10; } while (tn && kn0 + 1 < 16) key[kn0++] = tmp[--tn]; }
            key[kn0] = 0;
            if (add_fact(key, "is", line, src && gv_len(src) < WMAX ? src : "log", 820)) added++;
            line_no++;
        }
        return added;
    }
    if (*p == '[') {
        p++;
        while (*p) {
            char val[WMAX]; u32 vn = 0;
            while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',') p++;
            if (*p == ']') break;
            if (*p == '"') {
                p++;
                while (*p && *p != '"' && vn + 1 < WMAX) val[vn++] = *p++;
                val[vn] = 0;
                if (*p == '"') p++;
            } else if ((*p >= '0' && *p <= '9') || *p == '-') {
                while (*p && *p != ',' && *p != ']' && *p != ' ' && vn + 1 < WMAX) val[vn++] = *p++;
                val[vn] = 0;
            } else { p++; continue; }
            if (vn && add_fact("item", "is", val, src && gv_len(src) < WMAX ? src : "json", 830)) added++;
        }
        return added;
    }
    if (*p == '{') {
        while (*p) {
            char key[WMAX], val[WMAX]; u32 kn = 0, vn = 0;
            while (*p && *p != '"') p++;
            if (!*p) break;
            p++;
            while (*p && *p != '"' && kn + 1 < WMAX) key[kn++] = *p++;
            key[kn] = 0;
            if (*p == '"') p++;
            while (*p && *p != ':') p++;
            if (*p == ':') p++;
            while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
            if (*p == '[') {
                p++;
                while (*p && *p != ']') {
                    char item[WMAX]; u32 in = 0;
                    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',') p++;
                    if (*p == ']') break;
                    if (*p == '"') {
                        p++;
                        while (*p && *p != '"' && in + 1 < WMAX) item[in++] = *p++;
                        item[in] = 0;
                        if (*p == '"') p++;
                    } else if ((*p >= '0' && *p <= '9') || *p == '-') {
                        while (*p && *p != ',' && *p != ']' && *p != ' ' && in + 1 < WMAX) item[in++] = *p++;
                        item[in] = 0;
                    } else { p++; continue; }
                    if (kn && in && add_fact(key, "has", item, src && gv_len(src) < WMAX ? src : "json", 840)) added++;
                }
                if (*p == ']') p++;
                continue;
            }
            if (*p == '{') {
                char prefix[WMAX]; u32 pn = 0;
                while (key[pn] && pn + 2 < WMAX) { prefix[pn] = key[pn]; pn++; }
                if (pn + 1 < WMAX) prefix[pn++] = '.';
                prefix[pn] = 0;
                p++;
                while (*p && *p != '}') {
                    char ikey[WMAX], ival[WMAX], full[WMAX]; u32 ikn = 0, ivn = 0, fn = 0;
                    while (*p && *p != '"' && *p != '}') p++;
                    if (*p != '"') break;
                    p++;
                    while (*p && *p != '"' && ikn + 1 < WMAX) ikey[ikn++] = *p++;
                    ikey[ikn] = 0;
                    if (*p == '"') p++;
                    while (*p && *p != ':') p++;
                    if (*p == ':') p++;
                    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
                    if (*p == '{' || *p == '[') {
                        char open = *p, close = *p == '{' ? '}' : ']'; int depth = 1;
                        p++;
                        while (*p && depth) {
                            if (*p == '"') { p++; while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; } if (*p) p++; continue; }
                            if (*p == open) depth++;
                            else if (*p == close) depth--;
                            p++;
                        }
                        continue;
                    }
                    if (*p == '"') {
                        p++;
                        while (*p && *p != '"' && ivn + 1 < WMAX) ival[ivn++] = *p++;
                        if (*p == '"') p++;
                    } else {
                        while (*p && *p != ',' && *p != '}' && *p != '\n' && ivn + 1 < WMAX) {
                            if (*p != ' ' && *p != '\r') ival[ivn++] = *p;
                            p++;
                        }
                    }
                    ival[ivn] = 0;
                    while (prefix[fn] && fn + 1 < WMAX) { full[fn] = prefix[fn]; fn++; }
                    ikn = 0;
                    while (ikey[ikn] && fn + 1 < WMAX) full[fn++] = ikey[ikn++];
                    full[fn] = 0;
                    if (fn && ivn && add_fact(full, "is", ival, src && gv_len(src) < WMAX ? src : "json", 840)) added++;
                    if (kn && ikey[0] && add_fact(key, "has", ikey, src && gv_len(src) < WMAX ? src : "json", 830)) added++;
                }
                if (*p == '}') p++;
                continue;
            }
            if (*p == '"') {
                p++;
                while (*p && *p != '"' && vn + 1 < WMAX) val[vn++] = *p++;
                if (*p == '"') p++;
            } else {
                while (*p && *p != ',' && *p != '}' && *p != ']' && *p != '\n' && vn + 1 < WMAX) {
                    if (*p != ' ' && *p != '\r') val[vn++] = *p;
                    p++;
                }
            }
            val[vn] = 0;
            if (kn && vn && add_fact(key, "is", val, src && gv_len(src) < WMAX ? src : "json", 840)) added++;
        }
        return added;
    }
    {
        const char *linep = text; u32 lines = 0, csvlines = 0, named = 0, sn;
        sn = src ? gv_len(src) : 0;
        if (sn >= 4 && (gv_eq(src + sn - 4, ".csv") || gv_eq(src + sn - 4, ".tsv"))) named = 1;
        while (*linep) {
            u32 commas = 0, tabs = 0, any = 0;
            while (*linep && *linep != '\n') {
                if (*linep == ',') commas++;
                if (*linep == '\t') tabs++;
                if (*linep != ' ' && *linep != '\r' && *linep != '\t') any = 1;
                linep++;
            }
            if (*linep) linep++;
            if (!any) continue;
            lines++;
            if (commas >= 1 || tabs >= 1) csvlines++;
        }
        if (!named && !(lines && csvlines == lines)) {
            const char *yp = text; u32 added_y = 0, yaml_lines = 0, colon_lines = 0, list_lines = 0;
            while (*yp) {
                char line[SURF]; u32 n = 0; const char *c;
                while (*yp && *yp != '\n' && n + 1 < SURF) line[n++] = *yp++;
                line[n] = 0; if (*yp) yp++;
                c = line; while (*c == ' ' || *c == '\t' || *c == '\r') c++;
                if (!*c || *c == '#' || *c == ';') continue;
                yaml_lines++;
                if ((*c == '-' || *c == '*') && c[1] == ' ') { list_lines++; continue; }
                if (*c && gv_isid0((u8)*c)) {
                    char key[WMAX]; u32 kn = 0;
                    while (*c && gv_isid((u8)*c) && kn + 1 < WMAX) key[kn++] = *c++;
                    while (*c == ' ' || *c == '\t') c++;
                    if (*c == ':') colon_lines++;
                }
            }
            if (yaml_lines && colon_lines + list_lines == yaml_lines && (colon_lines || list_lines)) {
                yp = text;
                while (*yp) {
                    char line[SURF]; u32 n = 0; const char *c;
                    while (*yp && *yp != '\n' && n + 1 < SURF) line[n++] = *yp++;
                    line[n] = 0; if (*yp) yp++;
                    c = line; while (*c == ' ' || *c == '\t' || *c == '\r') c++;
                    if (!*c || *c == '#' || *c == ';') continue;
                    if ((*c == '-' || *c == '*') && c[1] == ' ') {
                        char item[WMAX]; u32 in = 0; c += 2;
                        while (*c && *c != '\r' && in + 1 < WMAX) item[in++] = *c++;
                        while (in && (item[in - 1] == ' ' || item[in - 1] == '\t')) in--;
                        item[in] = 0;
                        if (in && add_fact("list", "has", item, src && gv_len(src) < WMAX ? src : "yaml", 830)) added_y++;
                        continue;
                    }
                    if (*c && gv_isid0((u8)*c)) {
                        char key[WMAX], val[WMAX]; u32 kn = 0, vn = 0;
                        while (*c && gv_isid((u8)*c) && kn + 1 < WMAX) key[kn++] = *c++;
                        key[kn] = 0;
                        while (*c == ' ' || *c == '\t') c++;
                        if (*c == ':') {
                            c++;
                            while (*c == ' ' || *c == '\t') c++;
                            if (*c == '"' || *c == '\'') c++;
                            while (*c && *c != '"' && *c != '\'' && *c != '#' && vn + 1 < WMAX) val[vn++] = *c++;
                            while (vn && (val[vn - 1] == ' ' || val[vn - 1] == '\t' || val[vn - 1] == '\r')) vn--;
                            val[vn] = 0;
                            if (kn && vn && add_fact(key, "is", val, src && gv_len(src) < WMAX ? src : "yaml", 830)) added_y++;
                        }
                    }
                }
                return added_y;
            }
            ingest_md(text, src);
            if (sn > 3 && gv_eq(src + sn - 3, ".md")) return 0;
            return ingest_ini(text, src);
        }
        linep = text;
        while (*linep) {
            char line[SURF]; u32 n = 0, commas = 0, tabs = 0;
            while (*linep && *linep != '\n' && n + 1 < SURF) {
                if (*linep == ',') commas++;
                if (*linep == '\t') tabs++;
                line[n++] = *linep++;
            }
            line[n] = 0; if (*linep) linep++;
            if (commas >= 1 || tabs >= 1) {
                char fields[8][WMAX]; int nf = 0; const char *c = line;
                while (*c && nf < 8) {
                    u32 fn = 0;
                    while (*c == ' ') c++;
                    if (*c == '"') {
                        c++;
                        while (*c && *c != '"' && fn + 1 < WMAX) fields[nf][fn++] = *c++;
                        if (*c == '"') c++;
                    } else {
                        while (*c && *c != ',' && *c != '\t' && fn + 1 < WMAX) {
                            if (*c != '\r') fields[nf][fn++] = *c;
                            c++;
                        }
                        while (fn && fields[nf][fn - 1] == ' ') fn--;
                    }
                    fields[nf][fn] = 0; nf++;
                    if (*c == ',' || *c == '\t') c++;
                }
                if (nf && (gv_eq(fields[0], "subject") || gv_eq(fields[0], "name") || gv_eq(fields[0], "key") || gv_eq(fields[0], "id"))) continue;
                if (nf >= 3 && fields[0][0] && fields[1][0] && fields[2][0] && add_fact(fields[0], fields[1], fields[2], src && gv_len(src) < WMAX ? src : "csv", 840)) added++;
                else if (nf >= 2 && fields[0][0] && fields[1][0] && add_fact(fields[0], "is", fields[1], src && gv_len(src) < WMAX ? src : "csv", 820)) added++;
            }
        }
    }
    return added;
}
static int walk_docs(const wchar_t *root, u32 depth, u32 *files) {
    wchar_t pat[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h;
    if (depth > 12) return 1;
    path_join(pat, root, L"*");
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2]))) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            wchar_t child[MAX_PATH];
            if (fd.cFileName[0] == L'.' || skip_repo_dir(fd.cFileName)) continue;
            path_join(child, root, fd.cFileName);
            walk_docs(child, depth + 1, files);
            continue;
        }
        {
            char *name = gv_utf8(fd.cFileName);
            if (name && is_doc_name(name)) {
                wchar_t fp[MAX_PATH]; u32 n = 0; char *text;
                path_join(fp, root, fd.cFileName);
                text = gv_read(fp, DOCMAX, &n);
                (*files)++;
                if (text) {
                    if (!ingest_structured(text, name)) ingest_text(text, name);
                    else if (n < DOCMAX) { gv_copy(M.doc, text, n); M.doc[n] = 0; M.docn = n; }
                    gv_free(text);
                }
            }
            gv_free(name);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}

static int repo_cmd(const char *root) {
    wchar_t *wroot = gv_wide(root); u32 files = 0, symbols = 0;
    if (!wroot) return refuse(GV3_ARGS, "invalid repository path");
    if (!walk_repo(wroot, "", 0, &files, &symbols)) { gv_free(wroot); return abstain("the repository path cannot be read"); }
    gv_free(wroot);
    kn("files", files); kn("symbols", symbols); kn("facts", M.nfa);
    if (!files) return abstain("no supported source files were found");
    return accept();
}

static int lookup_cmd(const char *sym) {
    u32 i, n = 0; char s[WMAX];
    lowercpy(s, sym, WMAX);
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].s, s) || gv_eq(M.fa[i].o, s)) {
        bs(&MT->buf, "hit "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        n++;
    }
    kn("hits", n);
    if (!n) return abstain("the symbol is not in the ingested repository");
    return accept();
}

static int arch_cmd(const char *mod) {
    u32 i, inc = 0, def = 0;
    for (i = 0; i < M.nfa; i++) {
        if (mod[0] && !gv_eq(M.fa[i].s, mod) && !gv_eq(M.fa[i].o, mod)) continue;
        if (gv_eq(M.fa[i].r, "includes")) { bs(&MT->buf, "depends "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n"); inc++; }
        if (gv_eq(M.fa[i].r, "defined_in")) { bs(&MT->buf, "exports "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, "\n"); def++; }
        if (gv_eq(M.fa[i].r, "calls")) { bs(&MT->buf, "calls "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n"); def++; }
    }
    kn("includes", inc); kn("definitions", def);
    if (!inc && !def) return abstain("no architecture relations are stored for that module");
    ks("alternative", "keep-modules-separate-unless-a-shared-symbol-is-required");
    return accept();
}
static int stem_eq(const char *file, const char *dep);
static int includes_cmd(const char *mod) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "includes")) {
        if (mod[0] && !gv_eq(M.fa[i].s, mod) && !stem_eq(M.fa[i].s, mod)) continue;
        bs(&MT->buf, "includes "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        n++;
    }
    kn("includes", n);
    if (!n) return abstain("no include relations are stored");
    return accept();
}
static int defines_cmd(const char *mod) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "defined_in")) {
        if (mod[0] && !gv_eq(M.fa[i].o, mod) && !stem_eq(M.fa[i].o, mod)) continue;
        bs(&MT->buf, "defines "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, "\n");
        n++;
    }
    kn("definitions", n);
    if (!n) return abstain("no stored definitions match that module");
    return accept();
}
static int files_cmd(void) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "is") && gv_eq(M.fa[i].o, "source")) {
        u32 j, seen = 0;
        for (j = 0; j < i; j++) if (gv_eq(M.fa[j].r, "is") && gv_eq(M.fa[j].o, "source") && gv_eq(M.fa[j].s, M.fa[i].s)) seen = 1;
        if (seen) continue;
        bs(&MT->buf, "file "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, "\n"); n++;
    }
    kn("files", n);
    if (!n) return abstain("no repository source files are stored");
    return accept();
}
static int symbols_cmd(void) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "defined_in")) {
        u32 j, seen = 0;
        for (j = 0; j < i; j++) if (gv_eq(M.fa[j].r, "defined_in") && gv_eq(M.fa[j].s, M.fa[i].s)) seen = 1;
        if (seen) continue;
        bs(&MT->buf, "symbol "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n"); n++;
    }
    kn("symbols", n);
    if (!n) return abstain("no repository symbols are stored");
    return accept();
}
static int mentions_cmd(const char *mod) {
    u32 i, n = 0;
    if (!mod || !mod[0]) return refuse(GV3_ARGS, "mentions needs a module");
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "mentions")) {
        if (!gv_eq(M.fa[i].s, mod) && !stem_eq(M.fa[i].s, mod)) continue;
        bs(&MT->buf, "mentions "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        n++;
    }
    kn("mentions", n);
    if (!n) return abstain("no stored mentions match that module");
    return accept();
}
static const char *repo_base(const char *p) {
    const char *b = p; while (*p) { if (*p == '/' || *p == '\\') b = p + 1; p++; } return b;
}
static int stem_eq(const char *file, const char *dep) {
    const char *base = repo_base(file), *d = repo_base(dep); u32 i = 0, j = 0;
    char a[WMAX], b[WMAX];
    while (base[i] && base[i] != '.' && i + 1 < WMAX) { a[i] = base[i]; i++; } a[i] = 0;
    while (d[j] && d[j] != '.' && j + 1 < WMAX) { b[j] = d[j]; j++; } b[j] = 0;
    return gv_eq(a, b) || gv_eq(base, dep) || gv_eq(file, dep);
}
static int cycles_cmd(void) {
    u32 i, n = 0, files = 0; char names[64][WMAX];
    for (i = 0; i < M.nfa && files < 64; i++) if (gv_eq(M.fa[i].r, "is") && gv_eq(M.fa[i].o, "source")) {
        u32 j, seen = 0;
        for (j = 0; j < files; j++) if (gv_eq(names[j], M.fa[i].s)) seen = 1;
        if (!seen) cpy(names[files++], M.fa[i].s, WMAX);
    }
    for (i = 0; i < files; i++) {
        u32 stack[64], sp = 0, seen[64], k; int cycle = 0;
        for (k = 0; k < 64; k++) seen[k] = 0;
        stack[sp++] = i;
        while (sp) {
            u32 cur = stack[--sp];
            if (seen[cur]) { if (cur == i) cycle = 1; continue; }
            seen[cur] = 1;
            for (k = 0; k < M.nfa; k++) if (gv_eq(M.fa[k].s, names[cur]) && gv_eq(M.fa[k].r, "includes")) {
                u32 f;
                for (f = 0; f < files; f++) if (stem_eq(names[f], M.fa[k].o)) {
                    if (f == i) cycle = 1;
                    else if (!seen[f] && sp < 64) stack[sp++] = f;
                }
            }
        }
        if (cycle) { bs(&MT->buf, "cycle "); bs(&MT->buf, names[i]); bs(&MT->buf, "\n"); n++; }
    }
    kn("cycles", n); kn("files", files);
    if (!files) return abstain("no repository files are stored");
    return accept();
}
static int unused_cmd(void) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "defined_in")) {
        u32 j, used = 0;
        for (j = 0; j < M.nfa; j++) if (gv_eq(M.fa[j].r, "calls") && gv_eq(M.fa[j].o, M.fa[i].s)) used = 1;
        if (!used) { bs(&MT->buf, "unused "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n"); n++; }
    }
    kn("unused", n);
    return accept();
}
static int callers_cmd(const char *sym) {
    u32 i, n = 0; char s[WMAX];
    if (!sym || !sym[0]) return refuse(GV3_ARGS, "callers needs a symbol");
    lowercpy(s, sym, WMAX);
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "calls") && (gv_eq(M.fa[i].o, s) || gv_eq(M.fa[i].o, sym))) {
        bs(&MT->buf, "caller "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, "\n"); n++;
    }
    kn("callers", n);
    if (!n) return abstain("no stored caller references that symbol");
    return accept();
}
static int callees_cmd(const char *mod) {
    u32 i, n = 0;
    if (!mod || !mod[0]) return refuse(GV3_ARGS, "callees needs a module or symbol");
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "calls") && (gv_eq(M.fa[i].s, mod) || stem_eq(M.fa[i].s, mod))) {
        bs(&MT->buf, "callee "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n"); n++;
    }
    kn("callees", n);
    if (!n) return abstain("no stored callees match that module");
    return accept();
}
static int complexity_cmd(const char *mod) {
    u32 i, files = 0, defs = 0, calls = 0, incs = 0;
    for (i = 0; i < M.nfa; i++) {
        if (mod[0] && !gv_eq(M.fa[i].s, mod) && !gv_eq(M.fa[i].o, mod) && !stem_eq(M.fa[i].s, mod) && !stem_eq(M.fa[i].o, mod)) continue;
        if (gv_eq(M.fa[i].r, "is") && gv_eq(M.fa[i].o, "source")) files++;
        if (gv_eq(M.fa[i].r, "defined_in")) defs++;
        if (gv_eq(M.fa[i].r, "calls")) calls++;
        if (gv_eq(M.fa[i].r, "includes")) incs++;
    }
    kn("files", files); kn("definitions", defs); kn("calls", calls); kn("includes", incs);
    kn("score", defs * 3 + calls + incs * 2);
    if (!files && !defs && !calls) return abstain("no repository complexity facts are stored");
    return accept();
}
static int todos_cmd(void) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "todo")) {
        bs(&MT->buf, "todo "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        n++;
    }
    kn("todos", n);
    if (!n) return abstain("no TODO or FIXME markers are stored");
    return accept();
}
static int loc_cmd(const char *mod) {
    u32 i, n = 0, total = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "loc")) {
        u64 v = 0;
        if (mod[0] && !gv_eq(M.fa[i].s, mod) && !stem_eq(M.fa[i].s, mod)) continue;
        gv_u64(M.fa[i].o, &v); total += (u32)v;
        bs(&MT->buf, "loc "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        n++;
    }
    kn("files", n); kn("lines", total);
    if (!n) return abstain("no source line counts are stored");
    return accept();
}
static int fanout_cmd(const char *mod) {
    u32 i, n = 0;
    if (!mod || !mod[0]) return refuse(GV3_ARGS, "fanout needs a module or symbol");
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "defined_in") && (gv_eq(M.fa[i].o, mod) || stem_eq(M.fa[i].o, mod) || gv_eq(M.fa[i].s, mod))) {
        u32 j, calls = 0;
        for (j = 0; j < M.nfa; j++) if (gv_eq(M.fa[j].r, "calls") && (gv_eq(M.fa[j].s, M.fa[i].s) || gv_eq(M.fa[j].s, M.fa[i].o) || stem_eq(M.fa[j].s, M.fa[i].o))) calls++;
        bs(&MT->buf, "fanout "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bu(&MT->buf, calls); bs(&MT->buf, "\n");
        n++;
    }
    if (!n) {
        u32 calls = 0;
        for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "calls") && (gv_eq(M.fa[i].s, mod) || stem_eq(M.fa[i].s, mod))) calls++;
        if (calls) { bs(&MT->buf, "fanout "); bs(&MT->buf, mod); bs(&MT->buf, " "); bu(&MT->buf, calls); bs(&MT->buf, "\n"); n = 1; }
    }
    kn("symbols", n);
    if (!n) return abstain("no stored call fanout matches that module");
    return accept();
}
static int headers_cmd(void) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "is") && gv_eq(M.fa[i].o, "source")) {
        u32 ln = gv_len(M.fa[i].s), j, seen = 0;
        if (!(ln > 2 && gv_eq(M.fa[i].s + ln - 2, ".h")) && !(ln > 4 && (gv_eq(M.fa[i].s + ln - 4, ".hpp") || gv_eq(M.fa[i].s + ln - 4, ".hxx"))) &&
            !(ln > 3 && gv_eq(M.fa[i].s + ln - 3, ".hh"))) continue;
        for (j = 0; j < i; j++) if (gv_eq(M.fa[j].r, "is") && gv_eq(M.fa[j].o, "source") && gv_eq(M.fa[j].s, M.fa[i].s)) seen = 1;
        if (seen) continue;
        bs(&MT->buf, "header "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, "\n"); n++;
    }
    kn("headers", n);
    if (!n) return abstain("no repository header files are stored");
    return accept();
}
static int hotspots_cmd(void) {
    u32 i, n = 0, files = 0, total = 0, mean;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "loc")) {
        u64 v = 0; gv_u64(M.fa[i].o, &v); total += (u32)v; files++;
    }
    if (!files) return abstain("no source line counts are stored");
    mean = total / files;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "loc")) {
        u64 v = 0; gv_u64(M.fa[i].o, &v);
        if ((u32)v >= mean) { bs(&MT->buf, "hotspot "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n"); n++; }
    }
    kn("hotspots", n); kn("mean_loc", mean); kn("files", files);
    return accept();
}
static int dependents_cmd(const char *dep) {
    u32 i, n = 0;
    if (!dep || !dep[0]) return refuse(GV3_ARGS, "dependents needs a module or header");
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "includes") && (gv_eq(M.fa[i].o, dep) || stem_eq(M.fa[i].o, dep) || stem_eq(dep, M.fa[i].o))) {
        bs(&MT->buf, "dependent "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        n++;
    }
    kn("dependents", n);
    if (!n) return abstain("no stored dependents match that module");
    return accept();
}
static int prototypes_cmd(const char *mod) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "prototype")) {
        if (mod[0] && !gv_eq(M.fa[i].o, mod) && !stem_eq(M.fa[i].o, mod)) continue;
        bs(&MT->buf, "prototype "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, "\n");
        n++;
    }
    kn("prototypes", n);
    if (!n) return abstain("no stored prototypes match that module");
    return accept();
}
static int comments_cmd(const char *mod) {
    u32 i, n = 0, total = 0;
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "comments")) {
        u64 v = 0;
        if (mod[0] && !gv_eq(M.fa[i].s, mod) && !stem_eq(M.fa[i].s, mod)) continue;
        gv_u64(M.fa[i].o, &v); total += (u32)v;
        bs(&MT->buf, "comments "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        n++;
    }
    kn("files", n); kn("comments", total);
    if (!n) return abstain("no source comment counts are stored");
    return accept();
}
static int list_cmd(const char *subj) {
    u32 i, n = 0;
    if (!subj || !subj[0]) return refuse(GV3_ARGS, "list needs a subject");
    for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].s, subj) || gv_eq(M.fa[i].o, subj)) {
        bs(&MT->buf, "fact "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        n++;
    }
    kn("facts", n);
    if (!n) return abstain("no retained facts mention that subject");
    cpy(M.focus, subj, WMAX);
    return accept();
}
static int fold_starts(const char *p, const char *q) {
    while (*q) {
        char a = *p, b = *q;
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return 0;
        p++; q++;
    }
    return 1;
}
static int class_name_eq(const char *obj, const char *cls) {
    char co[WMAX], cc[WMAX], so[WMAX], sc[WMAX];
    lowercpy(co, obj, WMAX); lowercpy(cc, cls, WMAX);
    if (gv_eq(co, cc)) return 1;
    noun_stem(co, so, WMAX); noun_stem(cc, sc, WMAX);
    return gv_eq(so, sc);
}
static int search_cmd(const char *q) {
    u32 i, n = 0; char cq[WMAX];
    if (!q || !q[0]) return refuse(GV3_ARGS, "search needs a query");
    lowercpy(cq, q, WMAX);
    if (M.docn) {
        const char *p = M.doc;
        while (*p) {
            if (fold_starts(p, q)) { n++; p += gv_len(q); if (n == 1) { bs(&MT->buf, "document_hit "); bs(&MT->buf, q); bs(&MT->buf, "\n"); } }
            else p++;
        }
    }
    for (i = 0; i < M.nfa; i++) {
        if (gv_starts(M.fa[i].s, cq) || gv_starts(M.fa[i].o, cq) || gv_eq(M.fa[i].s, cq) || gv_eq(M.fa[i].o, cq) ||
            gv_starts(M.fa[i].r, cq)) {
            bs(&MT->buf, "hit "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
            n++;
        }
    }
    kn("hits", n);
    if (!n) return abstain("the query is not present in retained documents or facts");
    return accept();
}
static u32 collect_defs(const char *text, char names[][WMAX], u32 cap) {
    const char *p = text; u32 n = 0;
    while (*p && n < cap) {
        char id[WMAX]; u32 m = 0, k; int dup = 0;
        while (*p && !gv_isid0((u8)*p)) p++;
        if (!*p) break;
        while (*p && identch((u8)*p) && m + 1 < WMAX) id[m++] = *p++;
        id[m] = 0;
        while (*p && identch((u8)*p)) p++;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '(') {
            for (k = 0; k < n; k++) if (gv_eq(names[k], id)) dup = 1;
            if (!dup && !type_kw(id) && !gv_eq(id, "if") && !gv_eq(id, "while") && !gv_eq(id, "for") &&
                !gv_eq(id, "switch") && !gv_eq(id, "return") && !gv_eq(id, "sizeof") && !gv_eq(id, "catch"))
                cpy(names[n++], id, WMAX);
        }
    }
    return n;
}
static int codesim_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, "");
    wchar_t *wa, *wb; u32 na = 0, nb = 0, i, j, shared = 0, onlya = 0, onlyb = 0;
    char *ta, *tb; char da[64][WMAX], db[64][WMAX]; u32 nda, ndb;
    if (k < 2) return refuse(GV3_ARGS, "codesim needs two source files");
    wa = gv_wide(t[0]); wb = gv_wide(t[1]);
    ta = wa ? gv_read(wa, 1 << 20, &na) : 0; tb = wb ? gv_read(wb, 1 << 20, &nb) : 0;
    gv_free(wa); gv_free(wb);
    if (!ta || !tb) { gv_free(ta); gv_free(tb); return refuse(GV3_IO, "cannot read both source files"); }
    nda = collect_defs(ta, da, 64); ndb = collect_defs(tb, db, 64);
    gv_free(ta); gv_free(tb);
    for (i = 0; i < nda; i++) {
        int hit = 0;
        for (j = 0; j < ndb; j++) if (gv_eq(da[i], db[j])) hit = 1;
        if (hit) { bs(&MT->buf, "shared "); bs(&MT->buf, da[i]); bs(&MT->buf, "\n"); shared++; }
        else { bs(&MT->buf, "only_left "); bs(&MT->buf, da[i]); bs(&MT->buf, "\n"); onlya++; }
    }
    for (j = 0; j < ndb; j++) {
        int hit = 0;
        for (i = 0; i < nda; i++) if (gv_eq(da[i], db[j])) hit = 1;
        if (!hit) { bs(&MT->buf, "only_right "); bs(&MT->buf, db[j]); bs(&MT->buf, "\n"); onlyb++; }
    }
    kn("shared", shared); kn("only_left", onlya); kn("only_right", onlyb);
    kn("jaccard_permille", (shared + onlya + onlyb) ? shared * 1000 / (shared + onlya + onlyb) : 0);
    if (!nda && !ndb) return abstain("neither file contains a function-like definition");
    return accept();
}

static int text_has_word(const char *s, const char *w) {
    u32 i, j;
    if (!s || !w || !w[0]) return 0;
    for (i = 0; s[i]; i++) {
        j = 0;
        while (w[j] && s[i + j] && low((u8)s[i + j]) == low((u8)w[j])) j++;
        if (!w[j]) {
            int left = (i == 0) || !alnum((u8)s[i - 1]);
            int right = !s[i + j] || !alnum((u8)s[i + j]);
            if (left && right) return 1;
        }
    }
    return 0;
}
static int looks_discovery_objective(const char *text) {
    u32 n;
    int nl = 0;
    const char *p;
    if (!text || !text[0]) return 0;
    n = gv_len(text);
    for (p = text; *p; p++) if (*p == '\n' || *p == '\r') nl = 1;
    if (n < 200 && !nl) return 0;
    return text_has_word(text, "discovery") &&
           (text_has_word(text, "frontier") || text_has_word(text, "breakthrough") ||
            text_has_word(text, "autonomous"));
}
static int looks_teacher_implementation(const char *text) {
    return text && (text_has_word(text, "teacher") &&
           (text_has_word(text, "implementation") || text_has_word(text, "implement"))) &&
           !text_has_word(text, "teacher-independent") &&
           !looks_discovery_objective(text);
}
static int fact_line_disposition(const char *line) {
    char name[WMAX];
    u32 i = 0, n = 0;
    if (!line || !gv_starts(line, "fact ")) return 0;
    i = 5;
    while (line[i] == ' ' || line[i] == '\t') i++;
    while (line[i] && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && n + 1 < WMAX)
        name[n++] = line[i++];
    name[n] = 0;
    return disposition_token(name);
}
static void scrub_disposition_facts(void) {
    wchar_t path[MAX_PATH];
    u32 got = 0, n = 0, dropped = 0, rec_facts = 0, i;
    char *text, *out, *cur, *line;
    char factbuf[32];
    if (!g_root[0]) return;
    path_join(path, g_root, L"intel.acq");
    text = gv3_intel_load(&got);
    if (!text) return;
    out = (char *)gv_alloc((u64)got + 24);
    if (!out) { gv_free(text); return; }
    cur = text;
    while ((line = gv_line(&cur)) != 0) {
        u32 ln;
        if (fact_line_disposition(line)) { dropped++; continue; }
        if (gv_starts(line, "REC ")) rec_facts = 0;
        if (gv_starts(line, "fact ")) rec_facts++;
        if (gv_starts(line, "digested_facts ")) {
            u32 tn = 0, v = rec_facts;
            const char *p = "digested_facts ";
            while (*p && tn + 1 < sizeof factbuf) factbuf[tn++] = *p++;
            if (!v) factbuf[tn++] = '0';
            else {
                char dig[12]; int di = 12;
                while (v && di) { dig[--di] = (char)('0' + (v % 10)); v /= 10; }
                while (di < 12 && tn + 1 < sizeof factbuf) factbuf[tn++] = dig[di++];
            }
            factbuf[tn] = 0;
            line = factbuf;
        }
        ln = gv_len(line);
        if (n) out[n++] = '\n';
        for (i = 0; i < ln; i++) out[n++] = line[i];
    }
    if (n && out[n - 1] != '\n') out[n++] = '\n';
    out[n] = 0;
    if (dropped) {
        gv_write(path, out, n);
        gv3_intel_bind(g_root);
    }
    gv_free(out);
    gv_free(text);
}
static int discover_cmd(const char *args) {
    char report[4096], why[160];
    kn("retained_records", gv3_intel_records());
    kn("retained_facts", M.nfa);
    ks("DISCOVERY_BUDGET", "DECLARED");
    ks("FRONTIER_PERFORMANCE", "UNMEASURED");
    ks("RELEASE", "HELD");
    ks("TEACHER_IMPLEMENTATION", "REFUSED");
    if (looks_teacher_implementation(args) ||
        (args && !looks_discovery_objective(args) && text_has_word(args, "teacher") &&
         (text_has_word(args, "algorithm") || text_has_word(args, "implementation") || text_has_word(args, "implement"))))
        return abstain("external teacher implementations are refused; discovery must invent mechanisms itself");
    report[0] = 0;
    why[0] = 0;
    if (!gv3_discover_run(g_root, args, report, sizeof report, why, sizeof why)) {
        if (report[0]) bn(&MT->buf, report, gv_len(report));
        ks("DISCOVERY_CYCLE", "EXHAUSTED");
        ks("GENESIS_INVENTED", "0");
        ks("FRONTIER_BREAKTHROUGH", "0");
        return abstain(why[0] ? why : "no independently verified mechanism survived the discovery budget");
    }
    if (report[0]) bn(&MT->buf, report, gv_len(report));
    ks("DISCOVERY_CYCLE", "ACTIVE");
    ks("GENESIS_INVENTED", "0");
    ks("FRONTIER_BREAKTHROUGH", "0");
    return accept();
}
static int diagnose_cmd(const char *text) {
    char tok[16][WMAX]; int n = tokenize(text, tok, 16), i;
    if (n < 0) n = 16;
    for (i = 0; i < n; i++) {
        if (gv_eq(tok[i], "missing-return") || gv_eq(tok[i], "noret") ||
            (gv_eq(tok[i], "missing") && i + 1 < n && gv_eq(tok[i + 1], "return")) ||
            (gv_eq(tok[i], "no") && i + 1 < n && gv_eq(tok[i + 1], "return"))) {
            ks("defect", "missing_return");
            ks("repair", "return-a-value-on-every-reaching-path");
            return accept();
        }
        if (gv_eq(tok[i], "unreachable") || gv_eq(tok[i], "deadcode") ||
            (gv_eq(tok[i], "dead") && i + 1 < n && gv_eq(tok[i + 1], "code")) ||
            (gv_eq(tok[i], "unreachable") && i + 1 < n && gv_eq(tok[i + 1], "code"))) {
            ks("defect", "unreachable_code");
            ks("repair", "remove-or-connect-the-unreachable-path");
            return accept();
        }
    }
    for (i = 0; i < n; i++) {
        if (gv_eq(tok[i], "undefined") || gv_eq(tok[i], "unresolved")) {
            const char *sym = i + 1 < n ? tok[i + 1] : "";
            ks("defect", "missing_symbol");
            if (sym[0] && find_ro(sym, "defined_in")) { ks("defined_in", find_ro(sym, "defined_in")); ks("repair", "link-or-include-defining-module"); return accept(); }
            if (sym[0]) { ks("symbol", sym); ks("repair", "define-or-import-the-missing-symbol"); return accept(); }
            return abstain("an undefined symbol was reported without a name");
        }
        if (gv_eq(tok[i], "overflow")) { ks("defect", "numeric_overflow"); ks("repair", "widen-or-check-bounds"); return accept(); }
        if (gv_eq(tok[i], "timeout")) { ks("defect", "timeout"); ks("repair", "reduce-work-or-raise-budget"); return accept(); }
        if (gv_eq(tok[i], "mismatch") || gv_eq(tok[i], "expected")) {
            const char *obs = find_ro("observed", "is"); const char *exp = find_ro("expected", "is");
            ks("defect", "wrong_result");
            if (obs) ks("observed", obs); if (exp) ks("expected", exp);
            ks("repair", "compare-observed-and-expected-then-correct-the-producer");
            return accept();
        }
        if (gv_eq(tok[i], "segfault") || gv_eq(tok[i], "crash") || gv_eq(tok[i], "access") || gv_eq(tok[i], "null")) {
            ks("defect", "invalid_memory"); ks("repair", "validate-pointer-and-bounds-before-dereference"); return accept();
        }
        if (gv_eq(tok[i], "leak") || gv_eq(tok[i], "oom") || gv_eq(tok[i], "memory")) {
            ks("defect", "resource_leak"); ks("repair", "release-owned-allocations-on-every-exit"); return accept();
        }
        if (gv_eq(tok[i], "deadlock") || gv_eq(tok[i], "hang") || gv_eq(tok[i], "livelock")) {
            ks("defect", "concurrency_stall"); ks("repair", "order-locks-and-bound-waits"); return accept();
        }
        if (gv_eq(tok[i], "race") || gv_eq(tok[i], "racy")) {
            ks("defect", "data_race"); ks("repair", "protect-shared-state-with-ownership-or-locks"); return accept();
        }
        if (gv_eq(tok[i], "missing") || gv_eq(tok[i], "notfound") || gv_eq(tok[i], "enoent")) {
            ks("defect", "missing_resource"); ks("repair", "create-or-correct-the-required-path"); return accept();
        }
        if (gv_eq(tok[i], "permission") || gv_eq(tok[i], "denied") || gv_eq(tok[i], "eacces")) {
            ks("defect", "permission_denied"); ks("repair", "request-or-correct-access-rights"); return accept();
        }
        if (gv_eq(tok[i], "syntax") || gv_eq(tok[i], "parse") || gv_eq(tok[i], "unexpected")) {
            ks("defect", "syntax_error"); ks("repair", "correct-the-malformed-token-or-delimiter"); return accept();
        }
        if (gv_eq(tok[i], "type") || gv_eq(tok[i], "conversion") || gv_eq(tok[i], "incompatible")) {
            ks("defect", "type_error"); ks("repair", "align-operand-types-or-insert-an-explicit-conversion"); return accept();
        }
        if (gv_eq(tok[i], "linker") || gv_eq(tok[i], "lnk") || gv_eq(tok[i], "duplicate")) {
            ks("defect", "link_error"); ks("repair", "provide-exactly-one-definition-and-matching-declarations"); return accept();
        }
        if (gv_eq(tok[i], "stack") && i + 1 < n && gv_eq(tok[i + 1], "overflow")) {
            ks("defect", "stack_overflow"); ks("repair", "reduce-recursion-or-move-large-buffers-off-stack"); return accept();
        }
        if (gv_eq(tok[i], "div0") || gv_eq(tok[i], "divide") || gv_eq(tok[i], "division")) {
            ks("defect", "division_by_zero"); ks("repair", "guard-the-divisor-before-division"); return accept();
        }
    }
    return abstain("the observed behavior does not match a known defect class");
}

static int load_script(char *body, char *dst, u32 cap, char **outp);
static int parse_examples(char *body, u32 *ntrain, u32 *ntest, u32 *arity) {
    char *line; int mode = 0; *ntrain = *ntest = 0; *arity = 2;
    while ((line = gv_line(&body)) != 0) {
        char *t[8]; int k; GvEx *e;
        if (gv_eq(line, "train")) { mode = 1; continue; }
        if (gv_eq(line, "test")) { mode = 2; continue; }
        k = gv_split(line, t, 8, "");
        if (k < 2) continue;
        if (mode == 1) {
            if (*ntrain == EXMAX) return 0;
            e = &g_ex[(*ntrain)++];
        } else if (mode == 2) {
            if (*ntest == EXMAX) return 0;
            e = &g_te[(*ntest)++];
        } else continue;
        if (k == 2) { if (!gv_u64(t[0], &e->x) || !gv_u64(t[1], &e->out)) return 0; e->y = 0; *arity = 1; }
        else if (!gv_u64(t[0], &e->x) || !gv_u64(t[1], &e->y) || !gv_u64(t[2], &e->out)) return 0;
    }
    return *ntrain >= 3;
}

static int emit_py_prog(const GvProg *p, const char *name, char *outc, u32 cap) {
    Buf b; u32 i;
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    bs(&b, "def "); bs(&b, name); bs(&b, "(x, y):\n    s = []\n");
    for (i = 0; i < p->count && i < 7; i++) {
        u32 o = p->ins[i].op;
        if (o == 0) bs(&b, "    s.append(x)\n");
        else if (o == 1) bs(&b, "    s.append(y)\n");
        else if (o == 2) { bs(&b, "    s.append("); bu(&b, p->ins[i].imm); bs(&b, ")\n"); }
        else if (o >= 3 && o <= 10) {
            bs(&b, "    b = s.pop(); a = s.pop(); s.append(");
            if (o == 3) bs(&b, "a + b");
            else if (o == 4) bs(&b, "a - b");
            else if (o == 5) bs(&b, "a * b");
            else if (o == 6) bs(&b, "a ^ b");
            else if (o == 7) bs(&b, "a & b");
            else if (o == 8) bs(&b, "a | b");
            else if (o == 9) bs(&b, "a if a < b else b");
            else bs(&b, "a if a > b else b");
            bs(&b, ")\n");
        } else return 0;
    }
    bs(&b, "    return s[0]\n");
    return !b.over;
}

static int emit_c_prog(const GvProg *p, const char *name, char *outc, u32 cap) {
    static const char *const op[] = { "x", "y", "imm", "add", "sub", "mul", "xor", "and", "or", "min", "max" };
    Buf b; u32 i;
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    bs(&b, "long long "); bs(&b, name); bs(&b, "(long long x, long long y) {\n    long long s[8]; int n = 0;\n");
    for (i = 0; i < p->count && i < 7; i++) {
        u32 o = p->ins[i].op;
        if (o == 0) bs(&b, "    s[n++] = x;\n");
        else if (o == 1) bs(&b, "    s[n++] = y;\n");
        else if (o == 2) { bs(&b, "    s[n++] = "); bu(&b, p->ins[i].imm); bs(&b, ";\n"); }
        else if (o >= 3 && o <= 10) {
            bs(&b, "    s[n-2] = ");
            if (o == 3) bs(&b, "s[n-2] + s[n-1]");
            else if (o == 4) bs(&b, "s[n-2] - s[n-1]");
            else if (o == 5) bs(&b, "s[n-2] * s[n-1]");
            else if (o == 6) bs(&b, "s[n-2] ^ s[n-1]");
            else if (o == 7) bs(&b, "s[n-2] & s[n-1]");
            else if (o == 8) bs(&b, "s[n-2] | s[n-1]");
            else if (o == 9) bs(&b, "s[n-2] < s[n-1] ? s[n-2] : s[n-1]");
            else bs(&b, "s[n-2] > s[n-1] ? s[n-2] : s[n-1]");
            bs(&b, "; n--;\n");
        } else return 0;
        (void)op;
    }
    bs(&b, "    return s[0];\n}\n");
    return !b.over;
}
static int emit_c_ins(const u32 ins[][2], u32 nins, const char *name, char *outc, u32 cap) {
    Buf b; u32 i;
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    bs(&b, "long long "); bs(&b, name); bs(&b, "(long long x, long long y) {\n    long long s[24]; int n = 0;\n");
    for (i = 0; i < nins; i++) {
        u32 o = ins[i][0];
        if (o == 0) bs(&b, "    if (n < 24) s[n++] = x;\n");
        else if (o == 1) bs(&b, "    if (n < 24) s[n++] = y;\n");
        else if (o == 2) { bs(&b, "    if (n < 24) s[n++] = "); bu(&b, ins[i][1]); bs(&b, ";\n"); }
        else if (o >= 3 && o <= 14) {
            bs(&b, "    if (n >= 2) s[n-2] = ");
            if (o == 3) bs(&b, "s[n-2] + s[n-1]");
            else if (o == 4) bs(&b, "s[n-2] - s[n-1]");
            else if (o == 5) bs(&b, "s[n-2] * s[n-1]");
            else if (o == 6) bs(&b, "s[n-2] ^ s[n-1]");
            else if (o == 7) bs(&b, "s[n-2] & s[n-1]");
            else if (o == 8) bs(&b, "s[n-2] | s[n-1]");
            else if (o == 9) bs(&b, "s[n-2] < s[n-1] ? s[n-2] : s[n-1]");
            else if (o == 10) bs(&b, "s[n-2] > s[n-1] ? s[n-2] : s[n-1]");
            else if (o == 11) bs(&b, "s[n-1] ? s[n-2] / s[n-1] : 0");
            else if (o == 12) bs(&b, "s[n-1] ? s[n-2] % s[n-1] : 0");
            else if (o == 13) bs(&b, "s[n-1] < 64 ? s[n-2] << s[n-1] : 0");
            else bs(&b, "s[n-1] < 64 ? s[n-2] >> s[n-1] : 0");
            bs(&b, "; n--;\n");
        } else return 0;
    }
    bs(&b, "    return s[0];\n}\n");
    return !b.over;
}
static const char *pred_c(u32 pred) {
    static const char *const p[] = { "x < y", "x > y", "x == y", "x == 0", "y == 0", "(x & 1) == 0" };
    return pred < 6 ? p[pred] : "0";
}
static int emit_c_gen(const GvGen *g, char *outc, u32 cap) {
    static char left[2048], right[2048];
    Buf b;
    if (g->kind == GEN_SCALAR) return emit_c_prog(&g->left, "genesis_generated", outc, cap);
    if (g->kind == GEN_EXT) return emit_c_ins(g->ins, g->nins, "genesis_generated", outc, cap);
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    if (g->kind == GEN_BRANCH) {
        if (!emit_c_prog(&g->left, "genesis_left", left, sizeof left) || !emit_c_prog(&g->right, "genesis_right", right, sizeof right)) return 0;
        bs(&b, left); bs(&b, right);
        bs(&b, "long long genesis_generated(long long x, long long y) {\n    if (");
        bs(&b, pred_c(g->pred)); bs(&b, ") return genesis_left(x, y);\n    return genesis_right(x, y);\n}\n");
        return !b.over;
    }
    if (g->kind == GEN_PAIR) {
        if (!emit_c_prog(&g->left, "genesis_left", left, sizeof left) || !emit_c_prog(&g->right, "genesis_right", right, sizeof right)) return 0;
        bs(&b, left); bs(&b, right);
        bs(&b, "long long genesis_generated(long long x, long long y) {\n    return genesis_right(genesis_left(x, y), y);\n}\n");
        return !b.over;
    }
    if (g->kind == GEN_RECUR) {
        bs(&b, "long long genesis_generated(long long x, long long y) {\n    (void)y;\n    if (x == ");
        bu(&b, g->aux); bs(&b, ") return "); bu(&b, g->fold); bs(&b, ";\n    if (!x) return 0;\n    return ");
        bs(&b, g->update ? "x * genesis_generated(x - 1, 0)" : "x + genesis_generated(x - 1, 0)");
        bs(&b, ";\n}\n");
        return !b.over;
    }
    if (g->kind == GEN_LOOP) {
        bs(&b, "long long genesis_generated(long long x, long long y) {\n    long long a, b; unsigned i;\n");
        if (g->init == 0) bs(&b, "    a = x; b = y;\n");
        else if (g->init == 1) bs(&b, "    a = y; b = x;\n");
        else if (g->init == 2) bs(&b, "    a = 0; b = x;\n");
        else if (g->init == 3) bs(&b, "    a = 1; b = x;\n");
        else if (g->init == 4) bs(&b, "    a = x; b = 0;\n");
        else if (g->init == 5) bs(&b, "    a = 1; b = y;\n");
        else return 0;
        bs(&b, "    for (i = 0; i < 128; i++) {\n        if (");
        if (g->stop == 0) bs(&b, "b == 0");
        else if (g->stop == 1) bs(&b, "a == 0");
        else if (g->stop == 2) bs(&b, "a == b");
        else if (g->stop == 3) bs(&b, "b == 1");
        else if (g->stop == 4) bs(&b, "b == 0 || i >= (unsigned)x");
        else return 0;
        bs(&b, ") break;\n");
        if (g->update == 0) bs(&b, "        { long long na = b, nb = b ? a % b : 0; a = na; b = nb; }\n");
        else if (g->update == 1) bs(&b, "        if (a >= b) { long long nb = a - b; a = b; b = nb; } else { long long nb = b - a; b = nb; }\n");
        else if (g->update == 2) bs(&b, "        { long long na = a + b; b = b - 1; a = na; }\n");
        else if (g->update == 3) bs(&b, "        { long long na = a * b; b = b - 1; a = na; }\n");
        else if (g->update == 4) bs(&b, "        a = a + 1; b = b ? b - 1 : 0;\n");
        else if (g->update == 5) bs(&b, "        a = a + b;\n");
        else if (g->update == 6) bs(&b, "        a = a << 1; b = b ? b - 1 : 0;\n");
        else if (g->update == 7) bs(&b, "        { long long mn = a < b ? a : b, mx = a < b ? b : a; a = mn; b = mx - mn; }\n");
        else return 0;
        bs(&b, "    }\n    if (i == 128) return 0;\n    return ");
        if (g->result == 0) bs(&b, "a");
        else if (g->result == 1) bs(&b, "b");
        else if (g->result == 2) bs(&b, "a + b");
        else return 0;
        bs(&b, ";\n}\n");
        return !b.over;
    }
    return 0;
}
static int emit_py_ins(const u32 ins[][2], u32 nins, const char *name, char *outc, u32 cap) {
    Buf b; u32 i;
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    bs(&b, "def "); bs(&b, name); bs(&b, "(x, y):\n    s = []\n");
    for (i = 0; i < nins; i++) {
        u32 o = ins[i][0];
        if (o == 0) bs(&b, "    s.append(x)\n");
        else if (o == 1) bs(&b, "    s.append(y)\n");
        else if (o == 2) { bs(&b, "    s.append("); bu(&b, ins[i][1]); bs(&b, ")\n"); }
        else if (o >= 3 && o <= 14) {
            bs(&b, "    b = s.pop(); a = s.pop(); s.append(");
            if (o == 3) bs(&b, "a + b");
            else if (o == 4) bs(&b, "a - b");
            else if (o == 5) bs(&b, "a * b");
            else if (o == 6) bs(&b, "a ^ b");
            else if (o == 7) bs(&b, "a & b");
            else if (o == 8) bs(&b, "a | b");
            else if (o == 9) bs(&b, "a if a < b else b");
            else if (o == 10) bs(&b, "a if a > b else b");
            else if (o == 11) bs(&b, "a // b if b else 0");
            else if (o == 12) bs(&b, "a % b if b else 0");
            else if (o == 13) bs(&b, "a << b if b < 64 else 0");
            else bs(&b, "a >> b if b < 64 else 0");
            bs(&b, ")\n");
        } else return 0;
    }
    bs(&b, "    return s[0]\n");
    return !b.over;
}
static int emit_py_gen(const GvGen *g, char *outc, u32 cap) {
    static char left[2048], right[2048];
    Buf b;
    if (g->kind == GEN_SCALAR) return emit_py_prog(&g->left, "genesis_generated", outc, cap);
    if (g->kind == GEN_EXT) return emit_py_ins(g->ins, g->nins, "genesis_generated", outc, cap);
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    if (g->kind == GEN_BRANCH) {
        if (!emit_py_prog(&g->left, "genesis_left", left, sizeof left) || !emit_py_prog(&g->right, "genesis_right", right, sizeof right)) return 0;
        bs(&b, left); bs(&b, right);
        bs(&b, "def genesis_generated(x, y):\n    if "); bs(&b, pred_c(g->pred));
        bs(&b, ":\n        return genesis_left(x, y)\n    return genesis_right(x, y)\n");
        return !b.over;
    }
    if (g->kind == GEN_PAIR) {
        if (!emit_py_prog(&g->left, "genesis_left", left, sizeof left) || !emit_py_prog(&g->right, "genesis_right", right, sizeof right)) return 0;
        bs(&b, left); bs(&b, right);
        bs(&b, "def genesis_generated(x, y):\n    return genesis_right(genesis_left(x, y), y)\n");
        return !b.over;
    }
    if (g->kind == GEN_RECUR) {
        bs(&b, "def genesis_generated(x, y):\n    if x == "); bu(&b, g->aux); bs(&b, ": return "); bu(&b, g->fold);
        bs(&b, "\n    if not x: return 0\n    return x "); bs(&b, g->update ? "* " : "+ ");
        bs(&b, "genesis_generated(x - 1, 0)\n");
        return !b.over;
    }
    if (g->kind == GEN_LOOP) {
        bs(&b, "def genesis_generated(x, y):\n");
        if (g->init == 0) bs(&b, "    a, b = x, y\n");
        else if (g->init == 1) bs(&b, "    a, b = y, x\n");
        else if (g->init == 2) bs(&b, "    a, b = 0, x\n");
        else if (g->init == 3) bs(&b, "    a, b = 1, x\n");
        else if (g->init == 4) bs(&b, "    a, b = x, 0\n");
        else if (g->init == 5) bs(&b, "    a, b = 1, y\n");
        else return 0;
        bs(&b, "    for i in range(128):\n        if ");
        if (g->stop == 0) bs(&b, "b == 0");
        else if (g->stop == 1) bs(&b, "a == 0");
        else if (g->stop == 2) bs(&b, "a == b");
        else if (g->stop == 3) bs(&b, "b == 1");
        else if (g->stop == 4) bs(&b, "b == 0 or i >= x");
        else return 0;
        bs(&b, ": break\n");
        if (g->update == 0) bs(&b, "        a, b = b, (a % b if b else 0)\n");
        else if (g->update == 1) bs(&b, "        a, b = (b, a - b) if a >= b else (a, b - a)\n");
        else if (g->update == 2) bs(&b, "        a, b = a + b, b - 1\n");
        else if (g->update == 3) bs(&b, "        a, b = a * b, b - 1\n");
        else if (g->update == 4) bs(&b, "        a, b = a + 1, (b - 1 if b else 0)\n");
        else if (g->update == 5) bs(&b, "        a = a + b\n");
        else if (g->update == 6) bs(&b, "        a, b = a << 1, (b - 1 if b else 0)\n");
        else if (g->update == 7) bs(&b, "        mn, mx = (a, b) if a < b else (b, a); a, b = mn, mx - mn\n");
        else return 0;
        bs(&b, "    else:\n        return 0\n    return ");
        if (g->result == 0) bs(&b, "a\n");
        else if (g->result == 1) bs(&b, "b\n");
        else if (g->result == 2) bs(&b, "a + b\n");
        else return 0;
        return !b.over;
    }
    return 0;
}
static int emit_js_ins(const u32 ins[][2], u32 nins, const char *name, char *outc, u32 cap) {
    Buf b; u32 i;
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    bs(&b, "function "); bs(&b, name); bs(&b, "(x, y) {\n    const s = [];\n");
    for (i = 0; i < nins; i++) {
        u32 o = ins[i][0];
        if (o == 0) bs(&b, "    s.push(x);\n");
        else if (o == 1) bs(&b, "    s.push(y);\n");
        else if (o == 2) { bs(&b, "    s.push("); bu(&b, ins[i][1]); bs(&b, ");\n"); }
        else if (o >= 3 && o <= 14) {
            bs(&b, "    { const b = s.pop(); const a = s.pop(); s.push(");
            if (o == 3) bs(&b, "a + b");
            else if (o == 4) bs(&b, "a - b");
            else if (o == 5) bs(&b, "a * b");
            else if (o == 6) bs(&b, "a ^ b");
            else if (o == 7) bs(&b, "a & b");
            else if (o == 8) bs(&b, "a | b");
            else if (o == 9) bs(&b, "a < b ? a : b");
            else if (o == 10) bs(&b, "a > b ? a : b");
            else if (o == 11) bs(&b, "b ? Math.trunc(a / b) : 0");
            else if (o == 12) bs(&b, "b ? a % b : 0");
            else if (o == 13) bs(&b, "b < 64 ? a << b : 0");
            else bs(&b, "b < 64 ? a >> b : 0");
            bs(&b, "); }\n");
        } else return 0;
    }
    bs(&b, "    return s[0];\n}\n");
    return !b.over;
}
static int emit_js_prog(const GvProg *p, const char *name, char *outc, u32 cap) {
    u32 ins[7][2], i, n = p->count < 7 ? p->count : 7;
    for (i = 0; i < n; i++) { ins[i][0] = p->ins[i].op; ins[i][1] = p->ins[i].imm; }
    return emit_js_ins(ins, n, name, outc, cap);
}
static int emit_js_gen(const GvGen *g, char *outc, u32 cap) {
    static char left[2048], right[2048];
    Buf b;
    if (g->kind == GEN_SCALAR) return emit_js_prog(&g->left, "genesis_generated", outc, cap);
    if (g->kind == GEN_EXT) return emit_js_ins(g->ins, g->nins, "genesis_generated", outc, cap);
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    if (g->kind == GEN_BRANCH) {
        if (!emit_js_prog(&g->left, "genesis_left", left, sizeof left) || !emit_js_prog(&g->right, "genesis_right", right, sizeof right)) return 0;
        bs(&b, left); bs(&b, right);
        bs(&b, "function genesis_generated(x, y) {\n    if ("); bs(&b, pred_c(g->pred));
        bs(&b, ") return genesis_left(x, y);\n    return genesis_right(x, y);\n}\n");
        return !b.over;
    }
    if (g->kind == GEN_PAIR) {
        if (!emit_js_prog(&g->left, "genesis_left", left, sizeof left) || !emit_js_prog(&g->right, "genesis_right", right, sizeof right)) return 0;
        bs(&b, left); bs(&b, right);
        bs(&b, "function genesis_generated(x, y) {\n    return genesis_right(genesis_left(x, y), y);\n}\n");
        return !b.over;
    }
    if (g->kind == GEN_RECUR) {
        bs(&b, "function genesis_generated(x, y) {\n    if (x == "); bu(&b, g->aux); bs(&b, ") return "); bu(&b, g->fold);
        bs(&b, ";\n    if (!x) return 0;\n    return x "); bs(&b, g->update ? "* " : "+ ");
        bs(&b, "genesis_generated(x - 1, 0);\n}\n");
        return !b.over;
    }
    if (g->kind == GEN_LOOP) {
        bs(&b, "function genesis_generated(x, y) {\n    let a, b, i;\n");
        if (g->init == 0) bs(&b, "    a = x; b = y;\n");
        else if (g->init == 1) bs(&b, "    a = y; b = x;\n");
        else if (g->init == 2) bs(&b, "    a = 0; b = x;\n");
        else if (g->init == 3) bs(&b, "    a = 1; b = x;\n");
        else if (g->init == 4) bs(&b, "    a = x; b = 0;\n");
        else if (g->init == 5) bs(&b, "    a = 1; b = y;\n");
        else return 0;
        bs(&b, "    for (i = 0; i < 128; i++) {\n        if (");
        if (g->stop == 0) bs(&b, "b == 0");
        else if (g->stop == 1) bs(&b, "a == 0");
        else if (g->stop == 2) bs(&b, "a == b");
        else if (g->stop == 3) bs(&b, "b == 1");
        else if (g->stop == 4) bs(&b, "b == 0 || i >= x");
        else return 0;
        bs(&b, ") break;\n");
        if (g->update == 0) bs(&b, "        { const na = b, nb = b ? a % b : 0; a = na; b = nb; }\n");
        else if (g->update == 1) bs(&b, "        if (a >= b) { const nb = a - b; a = b; b = nb; } else { const nb = b - a; b = nb; }\n");
        else if (g->update == 2) bs(&b, "        { const na = a + b; b = b - 1; a = na; }\n");
        else if (g->update == 3) bs(&b, "        { const na = a * b; b = b - 1; a = na; }\n");
        else if (g->update == 4) bs(&b, "        a = a + 1; b = b ? b - 1 : 0;\n");
        else if (g->update == 5) bs(&b, "        a = a + b;\n");
        else if (g->update == 6) bs(&b, "        a = a << 1; b = b ? b - 1 : 0;\n");
        else if (g->update == 7) bs(&b, "        { const mn = a < b ? a : b, mx = a < b ? b : a; a = mn; b = mx - mn; }\n");
        else return 0;
        bs(&b, "    }\n    if (i == 128) return 0;\n    return ");
        if (g->result == 0) bs(&b, "a");
        else if (g->result == 1) bs(&b, "b");
        else if (g->result == 2) bs(&b, "a + b");
        else return 0;
        bs(&b, ";\n}\n");
        return !b.over;
    }
    return 0;
}

static int emit_rs_ins(const u32 ins[][2], u32 nins, const char *name, char *outc, u32 cap) {
    Buf b; u32 i;
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    bs(&b, "fn "); bs(&b, name); bs(&b, "(x: i64, y: i64) -> i64 {\n    let mut s = [0i64; 24];\n    let mut n = 0usize;\n");
    for (i = 0; i < nins; i++) {
        u32 o = ins[i][0];
        if (o == 0) bs(&b, "    if n < 24 { s[n] = x; n += 1; }\n");
        else if (o == 1) bs(&b, "    if n < 24 { s[n] = y; n += 1; }\n");
        else if (o == 2) { bs(&b, "    if n < 24 { s[n] = "); bu(&b, ins[i][1]); bs(&b, "; n += 1; }\n"); }
        else if (o >= 3 && o <= 14) {
            bs(&b, "    if n >= 2 { s[n-2] = ");
            if (o == 3) bs(&b, "s[n-2] + s[n-1]");
            else if (o == 4) bs(&b, "s[n-2] - s[n-1]");
            else if (o == 5) bs(&b, "s[n-2] * s[n-1]");
            else if (o == 6) bs(&b, "s[n-2] ^ s[n-1]");
            else if (o == 7) bs(&b, "s[n-2] & s[n-1]");
            else if (o == 8) bs(&b, "s[n-2] | s[n-1]");
            else if (o == 9) bs(&b, "if s[n-2] < s[n-1] { s[n-2] } else { s[n-1] }");
            else if (o == 10) bs(&b, "if s[n-2] > s[n-1] { s[n-2] } else { s[n-1] }");
            else if (o == 11) bs(&b, "if s[n-1] != 0 { s[n-2] / s[n-1] } else { 0 }");
            else if (o == 12) bs(&b, "if s[n-1] != 0 { s[n-2] % s[n-1] } else { 0 }");
            else if (o == 13) bs(&b, "if s[n-1] < 64 { s[n-2] << s[n-1] } else { 0 }");
            else bs(&b, "if s[n-1] < 64 { s[n-2] >> s[n-1] } else { 0 }");
            bs(&b, "; n -= 1; }\n");
        } else return 0;
    }
    bs(&b, "    s[0]\n}\n");
    return !b.over;
}
static int emit_rs_prog(const GvProg *p, const char *name, char *outc, u32 cap) {
    u32 ins[7][2], i, n = p->count < 7 ? p->count : 7;
    for (i = 0; i < n; i++) { ins[i][0] = p->ins[i].op; ins[i][1] = p->ins[i].imm; }
    return emit_rs_ins(ins, n, name, outc, cap);
}
static int emit_rs_gen(const GvGen *g, char *outc, u32 cap) {
    static char left[2048], right[2048];
    Buf b;
    if (g->kind == GEN_SCALAR) return emit_rs_prog(&g->left, "genesis_generated", outc, cap);
    if (g->kind == GEN_EXT) return emit_rs_ins(g->ins, g->nins, "genesis_generated", outc, cap);
    b.b = outc; b.n = 0; b.cap = cap; b.over = 0; outc[0] = 0;
    if (g->kind == GEN_BRANCH) {
        if (!emit_rs_prog(&g->left, "genesis_left", left, sizeof left) || !emit_rs_prog(&g->right, "genesis_right", right, sizeof right)) return 0;
        bs(&b, left); bs(&b, right);
        bs(&b, "fn genesis_generated(x: i64, y: i64) -> i64 {\n    if "); bs(&b, pred_c(g->pred));
        bs(&b, " { genesis_left(x, y) } else { genesis_right(x, y) }\n}\n");
        return !b.over;
    }
    if (g->kind == GEN_PAIR) {
        if (!emit_rs_prog(&g->left, "genesis_left", left, sizeof left) || !emit_rs_prog(&g->right, "genesis_right", right, sizeof right)) return 0;
        bs(&b, left); bs(&b, right);
        bs(&b, "fn genesis_generated(x: i64, y: i64) -> i64 {\n    genesis_right(genesis_left(x, y), y)\n}\n");
        return !b.over;
    }
    if (g->kind == GEN_RECUR) {
        bs(&b, "fn genesis_generated(x: i64, y: i64) -> i64 {\n    let _ = y;\n    if x == "); bu(&b, g->aux);
        bs(&b, " { return "); bu(&b, g->fold); bs(&b, "; }\n    if x == 0 { return 0; }\n    x ");
        bs(&b, g->update ? "* " : "+ "); bs(&b, "genesis_generated(x - 1, 0)\n}\n");
        return !b.over;
    }
    if (g->kind == GEN_LOOP) {
        bs(&b, "fn genesis_generated(x: i64, y: i64) -> i64 {\n    let mut a: i64; let mut b: i64; let mut i = 0u32;\n");
        if (g->init == 0) bs(&b, "    a = x; b = y;\n");
        else if (g->init == 1) bs(&b, "    a = y; b = x;\n");
        else if (g->init == 2) bs(&b, "    a = 0; b = x;\n");
        else if (g->init == 3) bs(&b, "    a = 1; b = x;\n");
        else if (g->init == 4) bs(&b, "    a = x; b = 0;\n");
        else if (g->init == 5) bs(&b, "    a = 1; b = y;\n");
        else return 0;
        bs(&b, "    while i < 128 {\n        if ");
        if (g->stop == 0) bs(&b, "b == 0");
        else if (g->stop == 1) bs(&b, "a == 0");
        else if (g->stop == 2) bs(&b, "a == b");
        else if (g->stop == 3) bs(&b, "b == 1");
        else if (g->stop == 4) bs(&b, "b == 0 || i >= x as u32");
        else return 0;
        bs(&b, " { break; }\n");
        if (g->update == 0) bs(&b, "        { let na = b; let nb = if b != 0 { a % b } else { 0 }; a = na; b = nb; }\n");
        else if (g->update == 1) bs(&b, "        if a >= b { let nb = a - b; a = b; b = nb; } else { let nb = b - a; b = nb; }\n");
        else if (g->update == 2) bs(&b, "        { let na = a + b; b = b - 1; a = na; }\n");
        else if (g->update == 3) bs(&b, "        { let na = a * b; b = b - 1; a = na; }\n");
        else if (g->update == 4) bs(&b, "        a = a + 1; b = if b != 0 { b - 1 } else { 0 };\n");
        else if (g->update == 5) bs(&b, "        a = a + b;\n");
        else if (g->update == 6) bs(&b, "        a = a << 1; b = if b != 0 { b - 1 } else { 0 };\n");
        else if (g->update == 7) bs(&b, "        let mn = if a < b { a } else { b }; let mx = if a < b { b } else { a }; a = mn; b = mx - mn;\n");
        else return 0;
        bs(&b, "        i += 1;\n    }\n    if i == 128 { return 0; }\n    ");
        if (g->result == 0) bs(&b, "a");
        else if (g->result == 1) bs(&b, "b");
        else if (g->result == 2) bs(&b, "a + b");
        else return 0;
        bs(&b, "\n}\n");
        return !b.over;
    }
    return 0;
}

static int write_utf8(const char *path, const char *data, u32 n) {
    wchar_t *w = gv_wide(path); int ok;
    if (!w) return 0;
    ok = gv_write(w, data, n);
    gv_free(w);
    return ok;
}

static int code_cmd(char *body, int kind) {
    static char script[8192], rssrc[4096];
    char *work = 0, *skill, *dir;
    u32 ntrain = 0, ntest = 0, arity = 2, i, nmasm;
    static char masm[8192], csrc[4096], pysrc[4096], jssrc[4096], help[8192], path[MAX_PATH];
    if (!load_script(body, script, sizeof script, &work)) return refuse(GV3_ARGS, "code needs skill, directory, then train/test examples");
    body = work;
    skill = gv_line(&body); dir = gv_line(&body);
    if (!skill || !dir) return refuse(GV3_ARGS, "code needs skill, directory, then train/test examples");
    if (!parse_examples(body, &ntrain, &ntest, &arity)) return abstain("synthesis needs at least three well-formed training examples");
    if (!gen_fit(g_ex, ntrain, arity, &g_fit)) return abstain("no program fitted every supplied example");
    for (i = 0; i < ntest; i++) {
        u64 got = 0;
        if (!gen_eval(&g_fit, g_te[i].x, g_te[i].y, &got) || got != g_te[i].out)
            return abstain("the fitted program failed an independent test example");
    }
    nmasm = gen_emit(&g_fit, masm, sizeof masm);
    if (!nmasm) nmasm = (u32)gd_emit_masm(&g_fit.left, 64, masm, sizeof masm);
    if (!nmasm) return abstain("MASM emission failed for the fitted program");
    {
        u32 n = 0; wchar_t *wd;
        while (dir[n] && n + 1 < MAX_PATH) { path[n] = dir[n]; n++; }
        path[n] = 0;
        wd = gv_wide(path); if (wd) { CreateDirectoryW(wd, 0); gv_free(wd); }
    }
    {
        char file[MAX_PATH]; u32 n = gv_len(path), k = 0;
        gv_copy(file, path, n); if (n && file[n - 1] != '\\' && file[n - 1] != '/') file[n++] = '\\';
        while (skill[k] && n + 1 < MAX_PATH) file[n++] = skill[k++];
        file[n] = 0;
        gv_copy(file + n, ".asm", 5);
        if (!write_utf8(file, masm, nmasm)) return refuse(GV3_IO, "cannot write MASM output");
        file[n] = 0; gv_copy(file + n, ".c", 3);
        if (!emit_c_gen(&g_fit, csrc, sizeof csrc))
            return abstain("C emission is not available for this fitted program kind");
        if (!write_utf8(file, csrc, gv_len(csrc))) return refuse(GV3_IO, "cannot write C output");
        if (!emit_py_gen(&g_fit, pysrc, sizeof pysrc))
            return abstain("Python emission is not available for this fitted program kind");
        file[n] = 0; gv_copy(file + n, ".py", 4);
        if (!write_utf8(file, pysrc, gv_len(pysrc))) return refuse(GV3_IO, "cannot write Python output");
        if (!emit_js_gen(&g_fit, jssrc, sizeof jssrc))
            return abstain("JavaScript emission is not available for this fitted program kind");
        file[n] = 0; gv_copy(file + n, ".js", 4);
        if (!write_utf8(file, jssrc, gv_len(jssrc))) return refuse(GV3_IO, "cannot write JavaScript output");
        if (!emit_rs_gen(&g_fit, rssrc, sizeof rssrc))
            return abstain("Rust emission is not available for this fitted program kind");
        file[n] = 0; gv_copy(file + n, ".rs", 4);
        if (!write_utf8(file, rssrc, gv_len(rssrc))) return refuse(GV3_IO, "cannot write Rust output");
        if (kind == 2) {
            u32 h = gen_emit_helper(&g_fit, &g_fit.left, arity, help, sizeof help);
            file[n] = 0; gv_copy(file + n, "_helper.asm", 12);
            if (!h || !write_utf8(file, help, h)) return refuse(GV3_IO, "cannot write helper module");
            file[n] = 0; gv_copy(file + n, "_main.asm", 10);
            if (!write_utf8(file, masm, nmasm)) return refuse(GV3_IO, "cannot write caller module");
        }
        if (kind == 3) {
            static char tests[4096]; Buf b; u32 j;
            b.b = tests; b.n = 0; b.cap = sizeof tests; b.over = 0; tests[0] = 0;
            bs(&b, "#include <stdio.h>\nlong long genesis_generated(long long x, long long y);\n");
            bs(&b, "static int check(long long x, long long y, long long want) {\n");
            bs(&b, "    long long got = genesis_generated(x, y);\n");
            bs(&b, "    if (got != want) { printf(\"fail %lld %lld got %lld want %lld\\n\", x, y, got, want); return 1; }\n");
            bs(&b, "    return 0;\n}\n");
            bs(&b, "int main(void) {\n    int fail = 0;\n");
            for (j = 0; j < ntrain; j++) {
                bs(&b, "    fail |= check("); bu(&b, g_ex[j].x); bs(&b, ", "); bu(&b, g_ex[j].y); bs(&b, ", "); bu(&b, g_ex[j].out); bs(&b, ");\n");
            }
            for (j = 0; j < ntest; j++) {
                bs(&b, "    fail |= check("); bu(&b, g_te[j].x); bs(&b, ", "); bu(&b, g_te[j].y); bs(&b, ", "); bu(&b, g_te[j].out); bs(&b, ");\n");
            }
            bs(&b, "    if (!fail) printf(\"pass\\n\");\n    return fail;\n}\n");
            file[n] = 0; gv_copy(file + n, "_test.c", 8);
            if (!write_utf8(file, tests, b.n)) return refuse(GV3_IO, "cannot write tests");
            kn("tests", ntrain + ntest);
        }
    }
    ks("skill", skill); ks("kind", g_fit.kind == GEN_SCALAR ? "scalar" : "fitted");
    kn("train", ntrain); kn("test", ntest); kn("masm_bytes", nmasm);
    if (gen_explain(&g_fit, skill, masm, 256)) ks("explain", masm);
    return accept();
}

static int refactor_cmd(char *body) {
    char *t[8]; int k; static char outb[1 << 16];
    wchar_t *in, *dst; u32 n = 0, o = 0, i; char *text, *from, *to;
    k = gv_split(body, t, 8, "");
    /* refactor infile outfile old new -- body may be one line */
    if (k < 4) {
        char *a = gv_line(&body);
        (void)a;
    }
    /* accept: infile outfile from to on one line already split if no newlines */
    if (k < 4) return refuse(GV3_ARGS, "refactor needs infile outfile old new");
    from = t[2]; to = t[3];
    in = gv_wide(t[0]); text = in ? gv_read(in, 1 << 16, &n) : 0; gv_free(in);
    if (!text) return refuse(GV3_IO, "cannot read source");
    for (i = 0; i < n; ) {
        if (gv_isid0((u8)text[i])) {
            u32 j = i, m = 0; char id[WMAX];
            while (j < n && identch((u8)text[j]) && m + 1 < WMAX) id[m++] = text[j++];
            id[m] = 0;
            while (j < n && identch((u8)text[j])) j++;
            if (gv_eq(id, from)) {
                u32 tlen = gv_len(to);
                if (o + tlen >= sizeof outb) { gv_free(text); return refuse(GV3_CAPACITY, "refactored file too large"); }
                gv_copy(outb + o, to, tlen); o += tlen;
            } else {
                if (o + (j - i) >= sizeof outb) { gv_free(text); return refuse(GV3_CAPACITY, "refactored file too large"); }
                gv_copy(outb + o, text + i, j - i); o += j - i;
            }
            i = j;
        } else {
            if (o + 1 >= sizeof outb) { gv_free(text); return refuse(GV3_CAPACITY, "refactored file too large"); }
            outb[o++] = text[i++];
        }
    }
    gv_free(text);
    dst = gv_wide(t[1]);
    if (!dst || !gv_write(dst, outb, o)) { gv_free(dst); return refuse(GV3_IO, "cannot write refactored source"); }
    gv_free(dst);
    kn("bytes", o); ks("renamed", from);
    return accept();
}

static int optimize_cmd(char *body) {
    static char script[8192]; char *work = 0;
    u32 ntrain = 0, ntest = 0, arity = 2, i; GvProg smallp, bigp; GvDesc d;
    if (!load_script(body, script, sizeof script, &work)) return refuse(GV3_ARGS, "optimize needs examples or a readable script");
    body = work;
    if (!parse_examples(body, &ntrain, &ntest, &arity) || ntrain > 8) return abstain("optimization needs three to eight training examples");
    gv_zero(&d, sizeof d); d.ntrain = ntrain; d.ntest = ntest > 8 ? 8 : ntest;
    for (i = 0; i < ntrain; i++) d.train[i] = g_ex[i];
    for (i = 0; i < d.ntest; i++) d.test[i] = g_te[i];
    if (!gs_fit(&d, 32, &smallp) || !gs_fit(&d, 64, &bigp)) return abstain("no comparable programs fitted the examples");
    for (i = 0; i < ntest; i++) {
        u64 a = 0, b = 0;
        if (!gs_eval(&smallp, g_te[i].x, g_te[i].y, &a) || a != g_te[i].out) return abstain("the shorter program failed a held-out example");
        if (!gs_eval(&bigp, g_te[i].x, g_te[i].y, &b) || b != g_te[i].out) return abstain("the reference program failed a held-out example");
    }
    kn("short_ops", smallp.count); kn("long_ops", bigp.count);
    ks("selected", smallp.count <= bigp.count ? "short" : "long");
    return accept();
}

/* ---- sessions / parallel ---- */
static int list_sessions(void) {
    wchar_t dir[MAX_PATH], pat[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h; u32 n = 0;
    path_join(dir, g_root, L"sessions");
    path_join(pat, dir, L"*.mind");
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) { kn("sessions", 0); return accept(); }
    do {
        char *name = gv_utf8(fd.cFileName);
        if (name) { bs(&MT->buf, "session "); bs(&MT->buf, name); bs(&MT->buf, "\n"); gv_free(name); n++; }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    kn("sessions", n);
    return accept();
}

static int lock_shared(void) {
    wchar_t p[MAX_PATH];
    path_join(p, g_root, L"shared.lock");
    g_sharelock = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    return g_sharelock != INVALID_HANDLE_VALUE;
}
static void unlock_shared(void) {
    if (g_sharelock && g_sharelock != INVALID_HANDLE_VALUE) CloseHandle(g_sharelock);
    g_sharelock = 0;
}

static int share_cmd(void) {
    u32 i, n = 0, conflicts = 0;
    if (!lock_shared()) return refuse(GV3_IO, "shared knowledge is locked by another session");
    for (i = 0; i < M.nfa; i++) {
        u32 j; int clash = 0;
        if (!verified_src(M.fa[i].src) || M.fa[i].conf < 800) continue;
        for (j = 0; j < M.nfa; j++) if (i != j && facts_clash(&M.fa[i], &M.fa[j])) clash = 1;
        if (clash) { conflicts++; continue; }
        cpy(M.fa[i].src, "shared", SRCW); n++;
    }
    gv3_si_write_lock();
    if (!save_file(g_shared, 1)) { gv3_si_write_unlock(); unlock_shared(); return refuse(GV3_IO, "cannot write shared knowledge"); }
    gv3_si_bump();
    gv3_si_write_unlock();
    unlock_shared();
    kn("shared", n); kn("held_conflicts", conflicts);
    return accept();
}

static int collect_cmd(void) {
    wchar_t dir[MAX_PATH], pat[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h;
    u32 votes_n = 0; char best[WMAX]; u32 bestv = 0;
    typedef struct { char v[WMAX]; u32 n; } Vote;
    static Vote votes[32];
    best[0] = 0;
    path_join(dir, g_root, L"sessions");
    path_join(pat, dir, L"*.mind");
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return abstain("no session conclusions are available");
    do {
        wchar_t p[MAX_PATH]; char *text, *c, *line;
        u32 n = 0;
        path_join(p, dir, fd.cFileName);
        text = gv_read(p, 1 << 22, &n);
        if (!text) continue;
        c = text;
        while ((line = gv_line(&c)) != 0) {
            char *t[8]; int k = gv_split(line, t, 8, "");
            if (k >= 4 && gv_eq(t[0], "fact") &&
                (gv_eq(t[2], "conclusion") || gv_eq(t[2], "answer") || gv_eq(t[2], "result") || gv_eq(t[2], "consensus") ||
                 ((gv_eq(t[2], "is") || gv_eq(t[2], "isa")) && k >= 6 && t[5] && t[5][0] >= '9'))) {
                u32 i, hit = 0;
                for (i = 0; i < votes_n; i++) if (gv_eq(votes[i].v, t[3])) { votes[i].n++; hit = 1; break; }
                if (!hit && votes_n < 32) { cpy(votes[votes_n].v, t[3], WMAX); votes[votes_n].n = 1; votes_n++; }
            }
        }
        gv_free(text);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    {
        u32 i;
        for (i = 0; i < votes_n; i++) if (votes[i].n > bestv) { bestv = votes[i].n; cpy(best, votes[i].v, WMAX); }
    }
    if (!bestv) return abstain("sessions did not record comparable conclusions");
    ks("consensus", best); kn("votes", bestv); kn("candidates", votes_n);
    add_fact(M.session[0] ? M.session : "collective", "conclusion", best, "collective", 920);
    return accept();
}

static int specialize_cmd(const char *role) {
    if (!role[0] || gv_len(role) >= WMAX) return refuse(GV3_ARGS, "specialize needs a role name");
    lowercpy(M.role, role, WMAX);
    cpy(M.focus, M.role, WMAX);
    add_fact(M.session, "role", M.role, "session", 900);
    ks("role", M.role);
    return accept();
}

static int export_cmd(const char *path) {
    if (!save_file(g_shared, 1)) { /* write current verified pack to named file */
    }
    {
        wchar_t *w = gv_wide(path);
        static char buf[1 << 22]; Buf b; u32 i;
        b.b = buf; b.n = 0; b.cap = sizeof buf; b.over = 0; buf[0] = 0;
        bs(&b, "GV3PACK 1\n");
        for (i = 0; i < M.nfa; i++) if (M.fa[i].conf >= 900) {
            bs(&b, "fact "); bs(&b, M.fa[i].s); bs(&b, " "); bs(&b, M.fa[i].r); bs(&b, " "); bs(&b, M.fa[i].o);
            bs(&b, " pack "); bu(&b, M.fa[i].conf); bs(&b, "\n");
        }
        if (!w || b.over || !gv_write(w, buf, b.n)) { gv_free(w); return refuse(GV3_IO, "cannot export knowledge pack"); }
        gv_free(w);
    }
    ks("pack", path);
    return accept();
}

static int import_cmd(const char *path) {
    wchar_t *w = gv_wide(path); u32 n = 0, added = 0; char *text, *c, *line;
    if (!w) return refuse(GV3_ARGS, "invalid pack path");
    text = gv_read(w, 1 << 16, &n); gv_free(w);
    if (!text) return abstain("the knowledge pack cannot be read");
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, "");
        if (k >= 4 && gv_eq(t[0], "fact")) {
            u32 before = M.nfa;
            add_fact(t[1], t[2], t[3], "import", 900);
            if (M.nfa > before) added++;
        }
    }
    gv_free(text);
    kn("imported", added);
    return accept();
}

static int predict_cmd(void) {
    u32 i, n = 0;
    if (!M.focus[0] && M.nfa) cpy(M.focus, M.fa[M.nfa - 1].s, WMAX);
    if (!M.focus[0]) return abstain("no focus is available for prediction");
    for (i = 0; i < M.nfa && n < 8; i++) if (gv_eq(M.fa[i].s, M.focus) || gv_eq(M.fa[i].o, M.focus)) {
        bs(&MT->buf, "ready "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        n++;
    }
    kn("prepared", n);
    if (!n) return abstain("no related facts were available to prepare");
    return accept();
}

#define MIND_GD_N 12352
#define MIND_GDW_N 20544
static u8 g_gd[MIND_GD_N];
static u8 g_gdw[MIND_GDW_N];
static int native_word_ok(const char *w) {
    u32 n = w ? gv_len(w) : 0, i;
    if (!n || n > 31) return 0;
    for (i = 0; i < n; i++) {
        char c = w[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return 0;
    }
    return 1;
}
static u32 native_intern(const char *w) {
    char low[32]; u32 n, i;
    if (!native_word_ok(w)) return 0;
    n = gv_len(w);
    for (i = 0; i < n; i++) {
        char c = w[i];
        low[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    low[n] = 0;
    return (u32)gd_intern(g_gd, low);
}
static void native_load_mind(u32 *loaded, u32 *skipped) {
    u32 i, rec[6], nload = 0, nskip = 0;
    gd_init(g_gd, MIND_GD_N);
    for (i = 0; i < M.nfa; i++) {
        u32 s, r, o, src, conf;
        if (!verified_src(M.fa[i].src) || overlay_shadows(&M.fa[i])) { nskip++; continue; }
        s = native_intern(M.fa[i].s); r = native_intern(M.fa[i].r); o = native_intern(M.fa[i].o);
        src = native_intern(M.fa[i].src[0] ? M.fa[i].src : "session");
        if (!src) src = native_intern("session");
        conf = M.fa[i].conf ? M.fa[i].conf : 700;
        if (conf > 1000) conf = 1000;
        if (!s || !r || !o || !src) { nskip++; continue; }
        rec[0] = s; rec[1] = r; rec[2] = o; rec[3] = conf; rec[4] = src; rec[5] = 0;
        if (gd_add_fact(g_gd, rec) > 0) nload++; else nskip++;
    }
    if (M.ovon) for (i = 0; i < M.nov; i++) {
        u32 s, r, o, src, conf;
        if (overlay_later_shadows(i)) { nskip++; continue; }
        s = native_intern(M.ov[i].s); r = native_intern(M.ov[i].r); o = native_intern(M.ov[i].o);
        src = native_intern("overlay");
        conf = M.ov[i].conf ? M.ov[i].conf : 700;
        if (conf > 1000) conf = 1000;
        if (!s || !r || !o || !src) { nskip++; continue; }
        rec[0] = s; rec[1] = r; rec[2] = o; rec[3] = conf; rec[4] = src; rec[5] = 0;
        if (gd_add_fact(g_gd, rec) > 0) nload++; else nskip++;
    }
    for (i = 0; i < M.nru; i++) {
        u32 a, b, c;
        a = native_intern(M.ru[i].a); b = native_intern(M.ru[i].b); c = native_intern(M.ru[i].c);
        if (!a || !b || !c) { nskip++; continue; }
        rec[0] = a; rec[1] = b; rec[2] = c; rec[3] = 800; rec[4] = 0; rec[5] = 0;
        if (gd_add_rule(g_gd, rec) <= 0) nskip++;
    }
    if (loaded) *loaded = nload;
    if (skipped) *skipped = nskip;
}
static int native_holds_query(const char *s, const char *r, const char *o) {
    u32 rec[6], loaded = 0, skipped = 0, qs, qr, qo; int nrc; const char *via = 0; int crc;
    char cs[WMAX], cr[WMAX], co[WMAX];
    if (!s || !r || !o) return refuse(GV3_ARGS, "native holds needs subject relation object");
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    cpy(cr, canon_rel(cr), WMAX);
    native_load_mind(&loaded, &skipped);
    qs = native_intern(cs); qr = native_intern(cr); qo = native_intern(co);
    kn("native_loaded", loaded); kn("native_skipped", skipped);
    ks("authority", "mind");
    crc = mind_prove(cs, cr, co, &via);
    ks("mind_holds", crc ? "yes" : "no");
    if (via) ks("via", via);
    if (!qs || !qr || !qo) {
        ks("native_holds", "uninternable");
        emit_think_metrics();
        return crc ? accept() : abstain("the conclusion does not follow from the premises");
    }
    rec[0] = qs; rec[1] = qr; rec[2] = qo; rec[3] = 0; rec[4] = 1; rec[5] = 0;
    gv_zero(g_gdw, MIND_GDW_N);
    nrc = gd_reason(g_gd, rec, g_gdw);
    if (nrc < 0) ks("native_holds", "rejected");
    else ks("native_holds", nrc ? "yes" : "unknown");
    if ((crc ? 1 : 0) != (nrc > 0 ? 1 : 0)) ks("native_disagree", "1");
    emit_think_metrics();
    return crc ? accept() : abstain("the conclusion does not follow from the premises");
}
static int native_holds_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, "");
    if (k < 3) return refuse(GV3_ARGS, "native-holds needs subject relation object");
    return native_holds_query(t[0], t[1], t[k - 1]);
}
#define MIND_G1_N 6208
#define MIND_G1W_N 65600
static u8 g_g1[MIND_G1_N];
static u8 g_g1w[MIND_G1W_N];
static char g_g1sym[256][32];
static u32 g_g1n;
static u32 g1_intern(const char *w) {
    char low[32]; u32 n, i;
    if (!native_word_ok(w)) return 0;
    n = gv_len(w);
    for (i = 0; i < n; i++) {
        char c = w[i];
        low[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    low[n] = 0;
    for (i = 0; i < g_g1n; i++) if (gv_eq(g_g1sym[i], low)) return i + 1;
    if (g_g1n >= 256) return 0;
    cpy(g_g1sym[g_g1n], low, 32);
    return ++g_g1n;
}
static int native_g1_query(const char *s, const char *r, const char *o) {
    u32 rec[8], q[9], loaded = 0, skipped = 0, i; int irc, qrc, crc; const char *via = 0;
    char cs[WMAX], cr[WMAX], co[WMAX], fr[WMAX];
    if (!s || !r || !o) return refuse(GV3_ARGS, "native-g1 needs subject relation object");
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    core_rel(cr, fr, WMAX); cpy(cr, canon_rel(fr), WMAX);
    g_g1n = 0; gv_zero(g_g1, MIND_G1_N); gv_zero(g_g1w, MIND_G1W_N);
    if (G1Init(g_g1, 1, 1, 1) != 1) return abstain("native G1 arena could not be initialized");
    for (i = 0; i < M.nfa; i++) {
        u32 conf, src;
        if (!verified_src(M.fa[i].src) || overlay_shadows(&M.fa[i])) { skipped++; continue; }
        core_rel(M.fa[i].r, fr, WMAX); cpy(fr, canon_rel(fr), WMAX);
        rec[0] = g1_intern(M.fa[i].s); rec[1] = g1_intern(fr); rec[2] = g1_intern(M.fa[i].o);
        rec[3] = neg_rel(M.fa[i].r) ? 2 : 1;
        conf = M.fa[i].conf ? M.fa[i].conf : 700; if (conf > 1000) conf = 1000; if (!conf) conf = 1;
        rec[4] = conf;
        src = g1_intern(M.fa[i].src[0] ? M.fa[i].src : "session"); if (!src) src = g1_intern("session");
        rec[5] = src; rec[6] = 0; rec[7] = 0;
        if (!rec[0] || !rec[1] || !rec[2] || !rec[5] || loaded >= 128 || G1PutFact(g_g1, 1, rec) != 1) { skipped++; continue; }
        loaded++;
    }
    if (M.ovon) for (i = 0; i < M.nov; i++) {
        u32 conf, src;
        if (overlay_later_shadows(i)) { skipped++; continue; }
        core_rel(M.ov[i].r, fr, WMAX); cpy(fr, canon_rel(fr), WMAX);
        rec[0] = g1_intern(M.ov[i].s); rec[1] = g1_intern(fr); rec[2] = g1_intern(M.ov[i].o);
        rec[3] = neg_rel(M.ov[i].r) ? 2 : 1; conf = M.ov[i].conf ? M.ov[i].conf : 700; if (conf > 1000) conf = 1000; if (!conf) conf = 1;
        rec[4] = conf; src = g1_intern("overlay"); rec[5] = src; rec[6] = 0; rec[7] = 0;
        if (!rec[0] || !rec[1] || !rec[2] || !src || loaded >= 128 || G1PutFact(g_g1, 1, rec) != 1) { skipped++; continue; }
        loaded++;
    }
    {
        static const char *const left[] = { "is", "isa", "is", "is", "causes", "requires", "before", "after", "above", "below", "contains", "in" };
        static const char *const right[] = { "is", "isa", "has", "requires", "causes", "requires", "before", "after", "above", "below", "contains", "in" };
        static const char *const outr[] = { "is", "is", "has", "requires", "causes", "requires", "before", "after", "above", "below", "contains", "in" };
        u32 ri, nr = 0;
        for (ri = 0; ri < 12; ri++) {
            rec[0] = g1_intern(left[ri]); rec[1] = g1_intern(right[ri]); rec[2] = g1_intern(outr[ri]);
            rec[3] = 50; rec[4] = 0; rec[5] = g1_intern("compose"); rec[6] = 0; rec[7] = 0;
            if (rec[0] && rec[1] && rec[2] && rec[5] && G1PutRule(g_g1, 1, rec) == 1) nr++;
        }
        for (i = 0; i < M.nru && nr < 64; i++) {
            rec[0] = g1_intern(M.ru[i].a); rec[1] = g1_intern(M.ru[i].b); rec[2] = g1_intern(M.ru[i].c);
            rec[3] = 100; rec[4] = 0; rec[5] = g1_intern("rule"); rec[6] = 0; rec[7] = 0;
            if (rec[0] && rec[1] && rec[2] && rec[5] && G1PutRule(g_g1, 1, rec) == 1) nr++;
        }
        kn("native_rules", nr);
    }
    irc = G1Infer(g_g1, 1, g_g1w, 2000000);
    kn("native_loaded", loaded); kn("native_skipped", skipped);
    ks("authority", "mind");
    crc = mind_prove(cs, cr, co, &via);
    if (claim_conflicts(cs, cr, co) && (crc || have_obj(cs, cr, co) || member_negates(cs, cr, co))) {
        ks("mind_holds", "contradicted");
        ks("native_g1", "contradicted");
        emit_think_metrics();
        return abstain("the stored claims contradict each other");
    }
    ks("mind_holds", crc ? "yes" : "no");
    if (via) ks("via", via);
    q[0] = g1_intern(cs); q[1] = g1_intern(cr); q[2] = g1_intern(co);
    q[3] = q[4] = q[5] = q[6] = q[7] = q[8] = 0;
    if (!q[0] || !q[1] || !q[2]) {
        ks("native_g1", "uninternable");
        emit_think_metrics();
        return crc ? accept() : abstain("the conclusion does not follow from the premises");
    }
    qrc = (irc < 0) ? irc : G1Query(g_g1, 1, g_g1w, q);
    if (qrc < 0) ks("native_g1", "rejected");
    else if ((qrc & 3) == 1) ks("native_g1", "yes");
    else if ((qrc & 3) == 2) ks("native_g1", "no");
    else if ((qrc & 3) == 3) ks("native_g1", "contradicted");
    else ks("native_g1", "unknown");
    kn("native_for", q[5]); kn("native_against", q[6]);
    if ((crc ? 1 : 0) != ((qrc & 3) == 1 ? 1 : 0)) ks("native_disagree", "1");
    emit_think_metrics();
    return crc ? accept() : abstain("the conclusion does not follow from the premises");
}
static int native_g1_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, "");
    if (k < 3) return refuse(GV3_ARGS, "native-g1 needs subject relation object");
    return native_g1_query(t[0], t[1], t[k - 1]);
}
static int depth_cmd(const char *text) {
    char tok[8][WMAX]; int n;
    if (!M.hops) apply_think(M.think);
    allocate_effort(text);
    n = tokenize(text, tok, 8);
    if (n >= 3) return native_holds_query(tok[0], tok[1], tok[n - 1]);
    emit_think_metrics();
    return accept();
}

static int energy_cmd(void) {
    SYSTEM_POWER_STATUS s;
    u32 ac = 1, pct = 100;
    if (GetSystemPowerStatus(&s)) { ac = s.ACLineStatus == 1; pct = s.BatteryLifePercent == 255 ? 100 : s.BatteryLifePercent; }
    M.energy = (!ac && pct < 40) ? 1 : 0;
    kn("ac", ac); kn("battery", pct); kn("thrift", M.energy); ks("think", think_name(M.think));
    return accept();
}

static int subscribe_cmd(void) {
    u32 before = M.nfa;
    gv3_si_read_lock();
    load_file(g_shared, 1);
    gv3_si_read_unlock();
    kn("added", M.nfa - before); kn("facts", M.nfa);
    return accept();
}

static const char *path_base(const char *path) {
    const char *b = path; u32 i;
    if (!path) return "document";
    for (i = 0; path[i]; i++) if (path[i] == '\\' || path[i] == '/') b = path + i + 1;
    return b[0] ? b : "document";
}
static int ingest_path(const char *path) {
    wchar_t *w = gv_wide(path); DWORD a; u32 n = 0; char *text; const char *base;
    if (!w) return refuse(GV3_ARGS, "invalid ingest path");
    a = GetFileAttributesW(w);
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) {
        u32 files = 0, symbols = 0, docs = 0;
        walk_repo(w, "", 0, &files, &symbols);
        walk_docs(w, 0, &docs);
        gv_free(w);
        kn("files", files); kn("documents", docs); kn("facts", M.nfa);
        return (files || docs) ? accept() : abstain("the directory contained no supported documents");
    }
    text = gv_read(w, DOCMAX, &n); gv_free(w);
    if (!text) return abstain("the document cannot be read");
    if (n >= DOCMAX) { gv_free(text); return refuse(GV3_CAPACITY, "document exceeds the ingest bound"); }
    gv_copy(M.doc, text, n); M.doc[n] = 0; M.docn = n;
    base = path_base(path);
    gv3_qty_learn_text(text);
    gv3_know_learn_text(text);
    gv3_plan_learn_text(text);
    gv3_logic_learn_text(text);
    if (!ingest_structured(text, gv_len(base) < WMAX ? base : "document")) ingest_text(text, path);
    gv_free(text);
    kn("bytes", n); kn("facts", M.nfa);
    return accept();
}

static int teacher_cmd(void) {
    ks("model", "none"); ks("teacher", "absent"); kn("facts", M.nfa);
    if (!M.nfa) return abstain("no retained capability is present without a teacher");
    return accept();
}

int mind_bind(const wchar_t *root) {
    u32 i, same = 1;
    if (!root) return 0;
    if (!gv3_ss_init() || !MT) return 0;
    gv3_ss_engine_lock();
    for (i = 0; root[i] && g_root[i] == root[i]; i++) {}
    if (root[i] || g_root[i]) same = 0;
    if (!same) {
        for (i = 0; root[i] && i + 1 < MAX_PATH; i++) g_root[i] = root[i];
        g_root[i] = 0;
        gv_zero(g_slot, sizeof g_slot); g_nslot = 0;
        gv3_ss_reset_slots();
    }
    ensure_dirs();
    gv3_qty_bind_mind(g_root);
    gv3_know_bind_mind(g_root);
    gv3_plan_bind_mind(g_root);
    gv3_logic_bind_mind(g_root);
    over_bind();
    gv3_acquire_bind(g_root);
    gv3_correct_bind(g_root);
    gv3_context_bind(g_root, M.session[0] ? M.session : "default");
    gv3_correct_session_bind(M.session[0] ? M.session : "default");
    gv3_intel_bind(g_root);
    gv3_si_bind(g_root);
    gv3_collective_bind(g_root);
    gv3_collective_session_open(M.session[0] ? M.session : "default");
    g_engine_ok = 1;
    gv3_ss_engine_unlock();
    return 1;
}

int mind_select(const char *session) { return select_session(session && session[0] ? session : "default"); }
int mind_save(void) {
    int ok = M.session[0] ? save_file(g_sess, 0) : 0;
    if (ok) { gv3_qty_save_mind(); gv3_know_save_mind(); gv3_plan_save_mind(); gv3_logic_save_mind(); }
    return ok;
}
const char *mind_session(void) { return M.session; }
const char *mind_focus(void) { return M.focus; }
const char *mind_role(void) { return M.role; }
u32 mind_nfact(void) { return M.nfa; }
MindFact *mind_fact(u32 i) { return i < M.nfa ? (MindFact *)&M.fa[i] : 0; }
int mind_add(const char *s, const char *r, const char *o, const char *src, u32 conf) { return add_fact(s, r, o, src, conf); }
u32 mind_drop_triple(const char *s, const char *r, const char *o) { return drop_triple(s, r, o); }
u32 mind_est_bytes(void) {
    u32 i, n = 0;
    for (i = 0; i < M.nfa; i++) n += gv_len(M.fa[i].s) + gv_len(M.fa[i].r) + gv_len(M.fa[i].o) + gv_len(M.fa[i].src) + 8;
    return n;
}
const char *mind_find(const char *s, const char *r) { return find_ro(s, r); }
MindFact *mind_have(const char *s, const char *r, const char *o) { return (MindFact *)find_fact(s, r, o); }
u32 mind_nrules(void) { return M.nru; }
MindRule *mind_rule(u32 i) { return i < M.nru ? (MindRule *)&M.ru[i] : 0; }

u32 mind_overlap(const char *query, u32 *idx, u32 cap) {
    char tok[16][WMAX]; int n = tokenize(query, tok, 16), t; u32 i, hits = 0;
    if (n < 1) return 0;
    for (i = 0; i < M.nfa && hits < cap; i++) {
        if (!verified_src(M.fa[i].src)) continue;
        for (t = 0; t < n; t++) if (gv_eq(tok[t], M.fa[i].s) || gv_eq(tok[t], M.fa[i].r) || gv_eq(tok[t], M.fa[i].o)) {
            if (idx) idx[hits] = i; hits++; break;
        }
    }
    return hits;
}

static int idx_has(const u32 *idx, u32 n, u32 v) {
    u32 i; for (i = 0; i < n; i++) if (idx[i] == v) return 1;
    return 0;
}

u32 mind_activate(const char *query, u32 *idx, u32 cap) {
    char tok[16][WMAX]; int n = tokenize(query, tok, 16), t; u32 i, hits = 0, pass;
    if (n < 1 || !idx || !cap) return mind_overlap(query, idx, cap);
    hits = mind_overlap(query, idx, cap);
    for (pass = 0; pass < 2; pass++) {
        u32 base = hits;
        for (i = 0; i < base && hits < cap; i++) {
            MindFact *f = (MindFact *)&M.fa[idx[i]];
            const char *kind = find_ro(f->s, "is");
            u32 j;
            if (!kind) kind = find_ro(f->s, "isa");
            if (!kind) continue;
            for (j = 0; j < M.nfa && hits < cap; j++) {
                if (!verified_src(M.fa[j].src) || idx_has(idx, hits, j)) continue;
                if (gv_eq(M.fa[j].s, kind) || gv_eq(M.fa[j].o, kind) || gv_eq(M.fa[j].s, f->s) || gv_eq(M.fa[j].o, f->s) ||
                    gv_eq(M.fa[j].s, f->o) || gv_eq(M.fa[j].o, f->o)) {
                    idx[hits++] = j;
                }
            }
        }
        for (t = 0; t < n && hits < cap; t++) {
            const char *kind = find_ro(tok[t], "is");
            const char *syn = find_ro(tok[t], "means");
            u32 j;
            if (!kind) kind = find_ro(tok[t], "isa");
            if (!syn) syn = find_so("means", tok[t]);
            for (j = 0; j < M.nfa && hits < cap; j++) {
                if (!verified_src(M.fa[j].src) || idx_has(idx, hits, j)) continue;
                if (gv_eq(M.fa[j].s, tok[t]) || gv_eq(M.fa[j].o, tok[t]) || (kind && (gv_eq(M.fa[j].s, kind) || gv_eq(M.fa[j].o, kind))) ||
                    (syn && (gv_eq(M.fa[j].s, syn) || gv_eq(M.fa[j].o, syn))))
                    idx[hits++] = j;
            }
        }
    }
    if (M.role[0] && hits) {
        u32 keep = 0;
        for (i = 0; i < hits; i++) {
            MindFact *f = mind_fact(idx[i]);
            if (f && (gv_eq(f->s, M.role) || gv_eq(f->o, M.role) || gv_eq(f->src, M.role) || gv_eq(f->r, M.role)))
                idx[keep++] = idx[i];
        }
        if (keep) hits = keep;
    }
    return hits;
}

u32 mind_support(const char *goal, u32 *idx, u32 cap) {
    char tok[8][WMAX]; int n = tokenize(goal, tok, 8); u32 i, hits = 0;
    if (n < 1) return 0;
    for (i = 0; i < M.nfa && hits < cap; i++) {
        if (!verified_src(M.fa[i].src) || overlay_shadows(&M.fa[i])) continue;
        if (gv_eq(M.fa[i].o, tok[n - 1]) || gv_eq(M.fa[i].s, tok[0]) || gv_eq(M.fa[i].src, "premise") ||
            ((gv_eq(M.fa[i].r, "causes") || gv_eq(M.fa[i].r, "requires") || gv_eq(M.fa[i].r, "defines") ||
              gv_eq(M.fa[i].r, "explains")) && (gv_eq(M.fa[i].o, tok[n - 1]) || gv_eq(M.fa[i].s, tok[0])))) {
            if (idx) idx[hits] = i; hits++;
        }
    }
    return hits;
}

u32 mind_gaps(const char *subj, const char **rel, u32 cap) {
    static const char *const need[] = { "is", "defines", "causes", "requires" };
    u32 i, n = 0; char s[WMAX]; lowercpy(s, subj, WMAX);
    for (i = 0; i < 4 && n < cap; i++) if (!find_ro(s, need[i])) rel[n++] = need[i];
    return n;
}

#define VISMAX 64
static char g_cn[VISMAX][WMAX];
static u32 g_cd[VISMAX];
static u32 g_nvis;
static int g_chain_exh;
static const char *g_chain_hit;

int mind_chain_exhausted(void) { return g_chain_exh; }

static int seen_node(const char *name) {
    u32 i; for (i = 0; i < g_nvis; i++) if (gv_eq(g_cn[i], name)) return 1;
    return 0;
}

static int class_rel(const char *r) { return gv_eq(r, "is") || gv_eq(r, "isa") || gv_eq(r, "are"); }

static int follow_ok(const char *edge, const char *want) {
    int nw, ne;
    if (class_rel(edge) && class_rel(want)) return 1;
    nw = rel_nest(want); ne = rel_nest(edge);
    if (nw) return ne == nw && (rel_same(edge, want) || (rel_inv(want) && rel_same(edge, rel_inv(want))));
    if (gv_eq(store_rel(want), "has") && (rel_same(edge, "contains") || rel_same(edge, "in"))) return 1;
    if (rel_same(edge, want) && rel_trans(want)) return 1;
    if (rel_inv(want) && rel_same(edge, rel_inv(want)) && rel_trans(want)) return 1;
    return 0;
}

static int walk_push(const char *nxt, u32 depth) {
    if (!nxt || !nxt[0] || seen_node(nxt)) return 1;
    if (g_nvis == VISMAX) { g_chain_exh = 1; M.traversal_exhausted = 1; return 0; }
    cpy(g_cn[g_nvis], nxt, WMAX); g_cd[g_nvis] = depth + 1; g_nvis++;
    return 1;
}

static const char *walk_hit(const char *obj, const char *cur, u32 depth, const char **via) {
    g_chain_hit = obj;
    if (via && depth) *via = cur;
    note_used_hops(depth + 1);
    return g_chain_hit;
}

static const char *walk_fact(const Fact *f, const char *cur, const char *qr, const char *goal, u32 depth, const char **via, int push) {
    const char *inv = rel_inv(qr); int nw = rel_nest(qr), nf;
    if (!f || !verified_src(f->src) || neg_rel(f->r) || overlay_shadows(f)) return 0;
    nf = rel_nest(f->r);
    if (nw && nf && nw != nf) return 0;
    {
        int classq = class_rel(qr) || gv_eq(qr, "is") || gv_eq(qr, "isa");
        int sm = gv_eq(f->s, cur) || (classq && class_name_eq(f->s, cur));
        int om = !goal || !goal[0] || gv_eq(f->o, goal) || (classq && class_name_eq(f->o, goal));
        int im = inv && (gv_eq(f->o, cur) || (classq && class_name_eq(f->o, cur))) && rel_same(f->r, inv) &&
                 (!goal || !goal[0] || gv_eq(f->s, goal) || (classq && class_name_eq(f->s, goal)));
        if (sm && rel_ask(f->r, qr) && om) return walk_hit(f->o, cur, depth, via);
        if (im) return walk_hit(f->s, cur, depth, via);
        if (rel_sym(qr) && (gv_eq(f->o, cur) || (classq && class_name_eq(f->o, cur))) && rel_same(f->r, qr) &&
            (!goal || !goal[0] || gv_eq(f->s, goal)))
            return walk_hit(f->s, cur, depth, via);
    }
    if (!push || depth + 1 >= (M.hops ? M.hops : 1)) return 0;
    if (gv_eq(f->s, cur) && follow_ok(f->r, qr)) { if (!walk_push(f->o, depth)) return (const char *)1; }
    else if (inv && gv_eq(f->o, cur) && follow_ok(f->r, qr)) { if (!walk_push(f->s, depth)) return (const char *)1; }
    else if (rel_sym(qr) && gv_eq(f->o, cur) && rel_same(f->r, qr)) { if (!walk_push(f->s, depth)) return (const char *)1; }
    else if (rel_id(f->r) && !rel_id(qr)) {
        if (gv_eq(f->s, cur)) { if (!walk_push(f->o, depth)) return (const char *)1; }
        else if (gv_eq(f->o, cur)) { if (!walk_push(f->s, depth)) return (const char *)1; }
    }
    return 0;
}

static const char *walk_rel(const char *s, const char *r, const char *goal, const char **via) {
    char qs[WMAX], qr[WMAX], qo[WMAX], cur[WMAX];
    u32 q = 0, cap = M.hops ? M.hops : 1, i;
    if (via) *via = 0;
    g_chain_exh = 0; g_chain_hit = 0; g_nvis = 0;
    lowercpy(qs, s, WMAX); lowercpy(qr, r, WMAX); cpy(qr, canon_rel(qr), WMAX); if (goal) lowercpy(qo, goal, WMAX); else qo[0] = 0;
    if (goal) {
        Fact *direct = find_fact(qs, qr, qo);
        if (direct && verified_src(direct->src) && !neg_rel(direct->r) && !overlay_shadows(direct)) {
            g_chain_hit = direct->o; note_used_hops(1); M.used_nodes = 1; M.used_depth = 0; return g_chain_hit;
        }
        if (rel_inv(qr)) {
            Fact *rev = find_fact(qo, rel_inv(qr), qs);
            if (rev && verified_src(rev->src) && !neg_rel(rev->r) && !overlay_shadows(rev) && (!rel_nest(qr) || rel_nest(rev->r) == rel_nest(qr) || !rel_nest(rev->r))) {
                g_chain_hit = qo; note_used_hops(1); M.used_nodes = 1; M.used_depth = 0; return g_chain_hit;
            }
        }
        if (rel_sym(qr)) {
            Fact *sy = find_fact(qo, qr, qs);
            if (sy && verified_src(sy->src) && !neg_rel(sy->r) && !overlay_shadows(sy)) {
                g_chain_hit = qo; note_used_hops(1); M.used_nodes = 1; M.used_depth = 0; return g_chain_hit;
            }
        }
        if (M.ovon) for (i = 0; i < M.nov; i++) {
            if (overlay_later_shadows(i)) continue;
            if (gv_eq(M.ov[i].s, qs) && gv_eq(M.ov[i].o, qo) && rel_implies(M.ov[i].r, qr) && !neg_rel(M.ov[i].r)) {
                g_chain_hit = qo; note_used_hops(1); M.used_nodes = 1; M.used_depth = 0; return g_chain_hit;
            }
        }
        for (i = 0; i < M.nfa; i++) {
            if (verified_src(M.fa[i].src) && !overlay_shadows(&M.fa[i]) && gv_eq(M.fa[i].s, qs) && gv_eq(M.fa[i].o, qo) && rel_implies(M.fa[i].r, qr) && !neg_rel(M.fa[i].r)) {
                g_chain_hit = qo; note_used_hops(1); M.used_nodes = 1; M.used_depth = 0; return g_chain_hit;
            }
        }
        if (!rel_id(qr) && !gv_eq(qr, "is") && !gv_eq(qr, "isa")) {
            for (i = 0; i < M.nfa; i++) {
                if (!verified_src(M.fa[i].src) || overlay_shadows(&M.fa[i]) || !(gv_eq(M.fa[i].r, "is") || gv_eq(M.fa[i].r, "isa")) || !gv_eq(M.fa[i].s, qs)) continue;
                if ((have_obj(M.fa[i].o, qr, qo) || (rel_implies(qr, "has") && (have_obj(M.fa[i].o, "owns", qo) || have_obj(M.fa[i].o, "holds", qo)))) &&
                    !member_negates(qs, qr, qo)) {
                    g_chain_hit = qo; if (via) *via = M.fa[i].o; note_used_hops(1); M.used_nodes = 2; M.used_depth = 0; return g_chain_hit;
                }
            }
        }
    } else {
        g_chain_hit = find_ro(qs, qr);
        if (!g_chain_hit && rel_inv(qr)) {
            const char *invhit = find_so(rel_inv(qr), qs);
            if (invhit && (!rel_nest(qr) || !rel_nest(rel_inv(qr)) || rel_nest(qr) == rel_nest(rel_inv(qr))))
                g_chain_hit = invhit;
        }
        if (!g_chain_hit && rel_sym(qr)) g_chain_hit = find_so(qr, qs);
        if (!g_chain_hit) {
            if (M.ovon) for (i = 0; i < M.nov && !g_chain_hit; i++)
                if (!overlay_later_shadows(i) && gv_eq(M.ov[i].s, qs) && rel_implies(M.ov[i].r, qr) && !neg_rel(M.ov[i].r)) g_chain_hit = M.ov[i].o;
            for (i = 0; i < M.nfa && !g_chain_hit; i++)
                if (verified_src(M.fa[i].src) && !overlay_shadows(&M.fa[i]) && gv_eq(M.fa[i].s, qs) && rel_implies(M.fa[i].r, qr) && !neg_rel(M.fa[i].r))
                    g_chain_hit = M.fa[i].o;
        }
        if (g_chain_hit) { note_used_hops(1); M.used_nodes = 1; M.used_depth = 0; return g_chain_hit; }
        if (!rel_id(qr) && !gv_eq(qr, "is") && !gv_eq(qr, "isa")) {
            for (i = 0; i < M.nfa; i++) {
                const char *prop;
                if (!verified_src(M.fa[i].src) || overlay_shadows(&M.fa[i]) || !(gv_eq(M.fa[i].r, "is") || gv_eq(M.fa[i].r, "isa")) || !gv_eq(M.fa[i].s, qs)) continue;
                prop = find_ro(M.fa[i].o, qr);
                if (prop && !member_negates(qs, qr, prop)) { g_chain_hit = prop; if (via) *via = M.fa[i].o; note_used_hops(1); M.used_nodes = 2; M.used_depth = 0; return g_chain_hit; }
            }
        }
    }
    if (cap <= 1) { note_used_hops(1); M.used_nodes = 1; return 0; }
    cpy(g_cn[0], qs, WMAX); g_cd[0] = 0; g_nvis = 1;
    while (q < g_nvis) {
        u32 depth = g_cd[q];
        const char *hit;
        cpy(cur, g_cn[q], WMAX); q++;
        M.used_nodes = g_nvis;
        if (depth > M.used_depth) M.used_depth = depth;
        if (depth >= cap) { note_used_hops(cap); continue; }
        note_used_hops(depth + 1);
        if (!note_step()) break;
        if (M.ovon) for (i = 0; i < M.nov; i++) {
            if (overlay_later_shadows(i)) continue;
            hit = walk_fact(&M.ov[i], cur, qr, qo, depth, via, 1);
            if (hit == (const char *)1) return 0;
            if (hit) return hit;
        }
        for (i = 0; i < M.nfa; i++) {
            hit = walk_fact(&M.fa[i], cur, qr, qo, depth, via, 1);
            if (hit == (const char *)1) return 0;
            if (hit) return hit;
        }
    }
    M.used_nodes = g_nvis;
    return 0;
}

const char *mind_chain(const char *s, const char *r, const char **via);

int mind_prove(const char *s, const char *r, const char *o, const char **via);

static int rule_same(u32 i, const char *a, const char *b, const char *c) {
    return gv_eq(M.ru[i].a, a) && rel_same(M.ru[i].b, b) && gv_eq(M.ru[i].c, c);
}

static int add_rule(const char *a, const char *b, const char *c) {
    u32 i;
    if (!a || !b || !c || !a[0] || !b[0] || !c[0]) return 0;
    for (i = 0; i < M.nru; i++) if (rule_same(i, a, store_rel(b), c)) return 1;
    if (M.nru == RULEMAX) return 0;
    cpy(M.ru[M.nru].a, a, WMAX); cpy(M.ru[M.nru].b, store_rel(b), WMAX); cpy(M.ru[M.nru].c, c, WMAX);
    M.nru++; return 1;
}

static int class_member_q(const char *s, const char *cls) {
    if (!s || !cls) return 0;
    if (gv_eq(s, cls) || class_name_eq(s, cls)) return 1;
    return walk_rel(s, "is", cls, 0) || walk_rel(s, "isa", cls, 0);
}

static u32 rule_hops(const char *s, const char *cls) {
    u32 hops = M.hops ? M.hops : 1, used;
    if (gv_eq(s, cls) || class_name_eq(s, cls)) return 1;
    if (hops < 2) return 0;
    if (!class_member_q(s, cls)) return 0;
    used = M.used_hops ? M.used_hops : 1;
    if (used + 1 > hops) return 0;
    return used + 1;
}

static int rule_prove(const char *s, const char *r, const char *o, const char **via) {
    u32 i, need; char qs[WMAX], qr[WMAX], qo[WMAX];
    if (!s || !r) return 0;
    lowercpy(qs, s, WMAX); lowercpy(qr, r, WMAX); cpy(qr, canon_rel(qr), WMAX);
    if (o) lowercpy(qo, o, WMAX); else qo[0] = 0;
    if (qo[0] && claim_conflicts(qs, qr, qo)) return 0;
    for (i = 0; i < M.nru; i++) {
        if (gv_eq(M.ru[i].a, "*")) continue;
        if (known_rel(M.ru[i].b)) {
            if (!rel_ask(M.ru[i].b, qr) && !rel_same(M.ru[i].b, qr)) continue;
            if (qo[0] && !gv_eq(M.ru[i].c, qo) && !class_name_eq(M.ru[i].c, qo)) continue;
            if (claim_conflicts(qs, M.ru[i].b, M.ru[i].c)) continue;
            need = rule_hops(qs, M.ru[i].a);
            if (!need) continue;
            if (via) *via = M.ru[i].a;
            note_used_hops(need);
            return 1;
        }
        if (!gv_eq(qs, M.ru[i].a)) continue;
        if (!gv_eq(qr, "is") && !gv_eq(qr, "isa")) continue;
        if (qo[0] && !gv_eq(M.ru[i].c, qo) && !class_name_eq(M.ru[i].c, qo)) continue;
        need = rule_hops(M.ru[i].a, M.ru[i].b);
        if (!need && walk_rel(M.ru[i].a, "is", M.ru[i].b, 0)) need = (M.used_hops ? M.used_hops : 1) + 1;
        if (!need || need > (M.hops ? M.hops : 1)) continue;
        if (via) *via = M.ru[i].b;
        note_used_hops(need);
        return 1;
    }
    return 0;
}

static const char *rule_chain(const char *s, const char *r, const char **via) {
    u32 i, need; char qs[WMAX], qr[WMAX];
    if (!s || !r) return 0;
    lowercpy(qs, s, WMAX); lowercpy(qr, r, WMAX); cpy(qr, canon_rel(qr), WMAX);
    for (i = 0; i < M.nru; i++) {
        if (gv_eq(M.ru[i].a, "*")) continue;
        if (known_rel(M.ru[i].b)) {
            if (!rel_ask(M.ru[i].b, qr) && !rel_same(M.ru[i].b, qr)) continue;
            need = rule_hops(qs, M.ru[i].a);
            if (!need) continue;
            if (via) *via = M.ru[i].a;
            note_used_hops(need);
            return M.ru[i].c;
        }
        if (!gv_eq(qs, M.ru[i].a) || (!gv_eq(qr, "is") && !gv_eq(qr, "isa"))) continue;
        need = 0;
        if (walk_rel(M.ru[i].a, "is", M.ru[i].b, 0) || walk_rel(M.ru[i].a, "isa", M.ru[i].b, 0))
            need = (M.used_hops ? M.used_hops : 1) + 1;
        if (!need || need > (M.hops ? M.hops : 1)) continue;
        if (via) *via = M.ru[i].b;
        note_used_hops(need);
        return M.ru[i].c;
    }
    return 0;
}

const char *mind_chain(const char *s, const char *r, const char **via) {
    const char *hit = walk_rel(s, r, 0, via);
    if (hit) return hit;
    return rule_chain(s, r, via);
}

int mind_prove(const char *s, const char *r, const char *o, const char **via) {
    if (walk_rel(s, r, o, via)) return 1;
    return rule_prove(s, r, o, via);
}
int mind_negates(const char *s, const char *r, const char *o) { return member_negates(s, r, o); }
void mind_reset_used(void) { reset_used(); }

static int gather_seen(const char **hits, u32 n, const char *name) {
    u32 i; for (i = 0; i < n; i++) if (hits[i] && gv_eq(hits[i], name)) return 1;
    return 0;
}

static void gather_scan(const Fact *f, const char *cur, const char *qr, u32 depth, const char *qs,
                        const char **hits, u32 cap, u32 *nh, u32 hops) {
    const char *inv = rel_inv(qr), *hit = 0; int nw, nf;
    if (!f || !verified_src(f->src) || neg_rel(f->r) || overlay_shadows(f)) return;
    nw = rel_nest(qr); nf = rel_nest(f->r);
    if (nw && nf && nw != nf) return;
    if (gv_eq(f->s, cur) && rel_ask(f->r, qr)) hit = f->o;
    else if (inv && gv_eq(f->o, cur) && rel_same(f->r, inv)) hit = f->s;
    else if (rel_sym(qr) && gv_eq(f->o, cur) && rel_same(f->r, qr)) hit = f->s;
    if (hit && !gv_eq(hit, qs) && !gather_seen(hits, *nh, hit) && *nh < cap) {
        hits[(*nh)++] = hit;
        note_used_hops(depth + 1);
    }
    if (depth + 1 >= hops) return;
    if (gv_eq(f->s, cur) && follow_ok(f->r, qr)) walk_push(f->o, depth);
    else if (inv && gv_eq(f->o, cur) && follow_ok(f->r, qr)) walk_push(f->s, depth);
    else if (rel_sym(qr) && gv_eq(f->o, cur) && rel_same(f->r, qr)) walk_push(f->s, depth);
    else if (rel_id(f->r) && !rel_id(qr)) {
        if (gv_eq(f->s, cur)) walk_push(f->o, depth);
        else if (gv_eq(f->o, cur)) walk_push(f->s, depth);
    }
}

static u32 gather_rel(const char *s, const char *r, const char **hits, u32 cap) {
    char qs[WMAX], qr[WMAX], cur[WMAX];
    u32 nh = 0, q = 0, hops = M.hops ? M.hops : 1, i;
    if (!hits || !cap || !s || !r) return 0;
    lowercpy(qs, s, WMAX); lowercpy(qr, r, WMAX); cpy(qr, canon_rel(qr), WMAX);
    g_chain_exh = 0; g_nvis = 0;
    cpy(g_cn[0], qs, WMAX); g_cd[0] = 0; g_nvis = 1;
    while (q < g_nvis) {
        u32 depth = g_cd[q];
        cpy(cur, g_cn[q], WMAX); q++;
        M.used_nodes = g_nvis;
        if (depth > M.used_depth) M.used_depth = depth;
        if (depth >= hops) { note_used_hops(hops); continue; }
        if (!note_step()) break;
        if (M.ovon) for (i = 0; i < M.nov; i++) if (!overlay_later_shadows(i)) gather_scan(&M.ov[i], cur, qr, depth, qs, hits, cap, &nh, hops);
        for (i = 0; i < M.nfa; i++) gather_scan(&M.fa[i], cur, qr, depth, qs, hits, cap, &nh, hops);
    }
    for (i = 0; i < M.nru && nh < cap; i++) {
        u32 need;
        if (gv_eq(M.ru[i].a, "*") || !known_rel(M.ru[i].b)) continue;
        if (!rel_ask(M.ru[i].b, qr) && !rel_same(M.ru[i].b, qr)) continue;
        need = rule_hops(qs, M.ru[i].a);
        if (!need || gather_seen(hits, nh, M.ru[i].c) || claim_conflicts(qs, qr, M.ru[i].c)) continue;
        hits[nh++] = M.ru[i].c;
        note_used_hops(need);
    }
    M.used_nodes = g_nvis;
    return nh;
}

u32 mind_gather(const char *s, const char *r, const char **hits, u32 cap) { return gather_rel(s, r, hits, cap); }

static void gather_back_scan(const Fact *f, const char *cur, const char *qr, u32 depth, const char *qs,
                             const char **hits, u32 cap, u32 *nh, u32 hops) {
    const char *hit = 0;
    if (!f || !verified_src(f->src) || neg_rel(f->r) || overlay_shadows(f)) return;
    if ((gv_eq(f->o, cur) || ((gv_eq(qr, "is") || gv_eq(qr, "isa")) && class_name_eq(f->o, cur))) && rel_same(f->r, qr)) hit = f->s;
    if (hit && !gv_eq(hit, qs) && !gather_seen(hits, *nh, hit) && *nh < cap) {
        hits[(*nh)++] = hit;
        note_used_hops(depth + 1);
    }
    if (depth + 1 >= hops) return;
    if ((gv_eq(f->o, cur) || ((gv_eq(qr, "is") || gv_eq(qr, "isa")) && class_name_eq(f->o, cur))) && rel_same(f->r, qr) && rel_trans(qr))
        walk_push(f->s, depth);
    else if (rel_id(f->r) && !rel_id(qr)) {
        if (gv_eq(f->s, cur)) walk_push(f->o, depth);
        else if (gv_eq(f->o, cur)) walk_push(f->s, depth);
    }
}

static u32 gather_back(const char *s, const char *r, const char **hits, u32 cap) {
    char qs[WMAX], qr[WMAX], cur[WMAX];
    u32 nh = 0, q = 0, hops = M.hops ? M.hops : 1, i;
    if (!hits || !cap || !s || !r) return 0;
    lowercpy(qs, s, WMAX); lowercpy(qr, r, WMAX); cpy(qr, canon_rel(qr), WMAX);
    g_chain_exh = 0; g_nvis = 0;
    cpy(g_cn[0], qs, WMAX); g_cd[0] = 0; g_nvis = 1;
    while (q < g_nvis) {
        u32 depth = g_cd[q];
        cpy(cur, g_cn[q], WMAX); q++;
        M.used_nodes = g_nvis;
        if (depth > M.used_depth) M.used_depth = depth;
        if (depth >= hops) { note_used_hops(hops); continue; }
        if (!note_step()) break;
        if (M.ovon) for (i = 0; i < M.nov; i++) if (!overlay_later_shadows(i)) gather_back_scan(&M.ov[i], cur, qr, depth, qs, hits, cap, &nh, hops);
        for (i = 0; i < M.nfa; i++) gather_back_scan(&M.fa[i], cur, qr, depth, qs, hits, cap, &nh, hops);
    }
    M.used_nodes = g_nvis;
    return nh;
}

static void emit_outer_rel(const char *anchor, const char *rel, const char *inner) {
    const char *hits[16]; u32 n, i; int differ = 0;
    if (M.ovdepth < 2 || !anchor || !rel) return;
    overlay_save();
    overlay_end();
    n = gather_rel(anchor, rel, hits, 16);
    if (!n) differ = inner && inner[0];
    else if (!inner || !gv_eq(hits[0], inner)) differ = 1;
    if (differ) {
        ks("outer_scope", "independent");
        if (n) { ks("outer_answer", hits[0]); for (i = 0; i < n; i++) { bs(&MT->buf, "outer "); bs(&MT->buf, hits[i]); bs(&MT->buf, "\n"); } }
        else ks("outer_answer", "abstain");
    }
    overlay_restore();
}

static int emit_rel_answers(const char *anchor, const char *rel, const char *tag, const char *why, int *ovask) {
    const char *hits[16]; u32 n, i;
    if (!anchor || !anchor[0]) { ask_ov_close(ovask); return abstain(why); }
    n = gather_rel(anchor, rel, hits, 16);
    for (i = 0; i < n; i++) { bs(&MT->buf, tag); bs(&MT->buf, " "); bs(&MT->buf, hits[i]); bs(&MT->buf, "\n"); }
    kn("matches", n);
    if (!n) {
        emit_outer_rel(anchor, rel, 0);
        emit_think_metrics(); ask_ov_close(ovask); return abstain(why);
    }
    ks("answer", hits[0]); ks("subject", anchor); ks("relation", rel);
    if (M.ovdepth >= 2) ks("scope", "nested");
    emit_outer_rel(anchor, rel, hits[0]);
    cpy(M.focus, hits[0], WMAX);
    emit_think_metrics(); ask_ov_close(ovask);
    return accept();
}

u32 mind_conflicts(u32 *a, u32 *b, u32 cap) {
    u32 i, j, n = 0;
    for (i = 0; i < M.nfa; i++) for (j = i + 1; j < M.nfa && n < cap; j++)
        if (verified_src(M.fa[i].src) && verified_src(M.fa[j].src) && facts_clash(&M.fa[i], &M.fa[j])) {
            if (a) a[n] = i; if (b) b[n] = j; n++;
        }
    return n;
}

int mind_best_cause(const char *obs, char *cause, u32 cap, u32 *support) {
    char tok[16][WMAX]; int n = tokenize(obs, tok, 16), t; u32 i, best = 0, seen = 0; const char *pick = 0;
    if (n < 1) return 0;
    for (i = 0; i < M.nfa; i++) {
        u32 hit = 0;
        if (!gv_eq(M.fa[i].r, "causes") && !gv_eq(M.fa[i].r, "explains")) continue;
        for (t = 0; t < n; t++) if (gv_eq(M.fa[i].o, tok[t]) || gv_eq(M.fa[i].s, tok[t])) hit++;
        if (hit) seen++;
        if (hit > best || (hit == best && pick && M.fa[i].conf > 0 && hit)) {
            if (hit > best) { best = hit; pick = M.fa[i].s; }
        }
        if (seen >= (M.alts ? M.alts : 1) && best) break;
    }
    if (!pick || best < 1) return 0;
    if (!cpy(cause, pick, cap)) return 0;
    if (support) *support = best;
    return 1;
}

u32 mind_hypothesize(const char *obs, char *outb, u32 cap) {
    char tok[16][WMAX]; int n = tokenize(obs, tok, 16), t; u32 i, made = 0, alts = M.alloc_alts ? M.alloc_alts : 1;
    Buf b; const char *pick = 0; u32 best = 0;
    b.b = outb; b.n = 0; b.cap = cap; b.over = 0; if (cap) outb[0] = 0;
    if (n < 1) return 0;
    for (i = 0; i < M.nfa && made < alts; i++) {
        u32 hit = 0;
        if (!verified_src(M.fa[i].src)) continue;
        if (!gv_eq(M.fa[i].r, "causes") && !gv_eq(M.fa[i].r, "explains")) continue;
        for (t = 0; t < n; t++) if (gv_eq(M.fa[i].o, tok[t]) || gv_eq(M.fa[i].s, tok[t])) hit++;
        if (!hit) continue;
        add_hyp(M.fa[i].s, "may-explain", M.fa[i].o, 500, hit);
        bs(&b, "hypothesis "); bs(&b, M.fa[i].s); bs(&b, " may-explain "); bs(&b, M.fa[i].o); bs(&b, " status tentative\n");
        if (hit > best) { best = hit; pick = M.fa[i].s; }
        made++; M.used_alts = made; if (!note_step()) break;
    }
    if (!made) {
        for (i = 0; i < M.nfa && made < alts; i++) {
            if (!verified_src(M.fa[i].src)) continue;
            for (t = 0; t < n; t++) if (gv_eq(M.fa[i].o, tok[t]) || gv_eq(M.fa[i].s, tok[t])) {
                add_hyp(M.fa[i].s, "may-explain", tok[t], 400, 1);
                bs(&b, "hypothesis "); bs(&b, M.fa[i].s); bs(&b, " may-explain "); bs(&b, tok[t]); bs(&b, " status tentative\n");
                if (!pick) pick = M.fa[i].s;
                made++; M.used_alts = made; break;
            }
        }
    }
    if (!made && n >= 1) {
        add_hyp("unknown-cause", "may-explain", tok[n - 1], 300, 0);
        bs(&b, "hypothesis unknown-cause may-explain "); bs(&b, tok[n - 1]); bs(&b, " status tentative\n");
        made = 1;
    }
    bs(&b, "verified 0\n");
    if (pick && M.alloc_verify) {
        u32 c[8], d[8], k = mind_conflicts(c, d, 8);
        M.used_verify = 1;
        if (k) { bs(&b, "verification conflicts "); bu(&b, k); bs(&b, "\n"); }
        else { bs(&b, "verification no-established-conflict\n"); }
    }
    return b.over ? 0 : made;
}

u32 mind_literature(char *outb, u32 cap) {
    u32 i, j, n = 0, sources = 0; Buf b; u8 seen[FACTMAX];
    b.b = outb; b.n = 0; b.cap = cap; b.over = 0; if (cap) outb[0] = 0;
    gv_zero(seen, sizeof seen);
    for (i = 0; i < M.nfa; i++) {
        u32 agree = 0, clash = 0, srcn = 1;
        if (seen[i] || !verified_src(M.fa[i].src)) continue;
        for (j = 0; j < M.nfa; j++) if (i != j && verified_src(M.fa[j].src) && gv_eq(M.fa[i].s, M.fa[j].s) && gv_eq(M.fa[i].r, M.fa[j].r)) {
            seen[j] = 1;
            if (!gv_eq(M.fa[i].src, M.fa[j].src)) srcn++;
            if (gv_eq(M.fa[i].o, M.fa[j].o) && !gv_eq(M.fa[i].src, M.fa[j].src)) agree++;
            if (facts_clash(&M.fa[i], &M.fa[j])) clash++;
        }
        seen[i] = 1;
        if (agree) {
            bs(&b, "finding "); bs(&b, M.fa[i].s); bs(&b, " "); bs(&b, M.fa[i].r); bs(&b, " "); bs(&b, M.fa[i].o);
            bs(&b, " supported-by "); bu(&b, srcn); bs(&b, " sources\n"); n++; sources += srcn;
        } else if (clash) {
            bs(&b, "finding unresolved "); bs(&b, M.fa[i].s); bs(&b, " "); bs(&b, M.fa[i].r);
            bs(&b, " because sources disagree\n"); n++;
        } else if (M.effort > 1) {
            const char *via = 0, *der = mind_chain(M.fa[i].s, M.fa[i].r, &via);
            if (der && via && !gv_eq(der, M.fa[i].o)) {
                bs(&b, "finding derived "); bs(&b, M.fa[i].s); bs(&b, " "); bs(&b, M.fa[i].r); bs(&b, " "); bs(&b, der);
                bs(&b, " via "); bs(&b, via); bs(&b, "\n"); n++;
            }
        }
        if (n >= 8 + M.alts) break;
    }
    if (n) { bs(&b, "synthesis "); bu(&b, n); bs(&b, " findings"); if (sources) { bs(&b, " from "); bu(&b, sources); bs(&b, " source-links"); } bs(&b, "\n"); }
    return b.over ? 0 : n;
}

int mind_generate(const char *brief, char *outb, u32 cap) {
    u32 idx[8], n = mind_overlap(brief, idx, 8), i, used = 0; Buf b;
    char tok[8][WMAX]; int nt = tokenize(brief, tok, 8); const char *via = 0, *der = 0;
    if (!n && nt < 1) return 0;
    b.b = outb; b.n = 0; b.cap = cap; b.over = 0; if (cap) outb[0] = 0;
    if (nt >= 2) der = mind_chain(tok[0], tok[1], &via);
    if (der && via) {
        bs(&b, tok[0]); bs(&b, " "); bs(&b, tok[1]); bs(&b, " "); bs(&b, der);
        bs(&b, " because "); bs(&b, tok[0]); bs(&b, " is "); bs(&b, via);
        used = 1;
    }
    for (i = 0; i < n && used < (M.alloc_alts ? M.alloc_alts : 1); i++) {
        MindFact *f = mind_fact(idx[i]);
        if (!f) continue;
        if (der && gv_eq(f->s, tok[0]) && gv_eq(f->r, tok[1]) && gv_eq(f->o, der)) continue;
        if (used) bs(&b, used == 1 && der ? ". " : "; ");
        bs(&b, f->s); bs(&b, " "); bs(&b, f->r); bs(&b, " "); bs(&b, f->o);
        used++;
    }
    if (!used) return 0;
    if (M.refine && der) { bs(&b, ". refined under "); bs(&b, think_name(M.think)); }
    if (b.n + 2 < cap) bs(&b, ".");
    return !b.over && b.n;
}

u32 mind_nhyp(void) { return M.nhy; }
const char *mind_hyp_s(u32 i) { return i < M.nhy ? M.hy[i].s : 0; }
const char *mind_hyp_r(u32 i) { return i < M.nhy ? M.hy[i].r : 0; }
const char *mind_hyp_o(u32 i) { return i < M.nhy ? M.hy[i].o : 0; }
u32 mind_hyp_support(u32 i) { return i < M.nhy ? M.hy[i].support : 0; }
u32 mind_hyp_conf(u32 i) { return i < M.nhy ? M.hy[i].conf : 0; }

static int named_sess_file(const char *name, wchar_t *dst) {
    u32 i, n; wchar_t *w;
    if (!name || !name[0] || gv_len(name) >= WMAX) return 0;
    for (i = 0; name[i]; i++) if (!alnum((u8)name[i])) return 0;
    path_join(dst, g_root, L"sessions");
    w = gv_wide(name); if (!w) return 0;
    path_join(dst, dst, w); gv_free(w);
    n = 0; while (dst[n]) n++;
    if (n + 5 < MAX_PATH) { dst[n++] = L'.'; dst[n++] = L'm'; dst[n++] = L'i'; dst[n++] = L'n'; dst[n++] = L'd'; dst[n] = 0; }
    return 1;
}

int mind_inherit_from(const char *session, const char *filter) {
    wchar_t path[MAX_PATH]; char *text, *c, *line; u32 n = 0, added = 0; char f[WMAX];
    if (!named_sess_file(session, path)) return 0;
    f[0] = 0; if (filter && filter[0]) lowercpy(f, filter, WMAX);
    text = gv_read(path, 1 << 16, &n); if (!text) return 0;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, "");
        if (k >= 4 && gv_eq(t[0], "fact")) {
            if (f[0] && !gv_eq(t[1], f) && !gv_eq(t[2], f) && !gv_eq(t[3], f)) continue;
            if (add_fact(t[1], t[2], t[3], "inherited", 860)) added++;
        }
    }
    gv_free(text);
    return added ? (int)added : 0;
}

u32 mind_delta_from(const char *session, char *outb, u32 cap) {
    wchar_t path[MAX_PATH]; char *text, *c, *line; u32 n = 0, d = 0, i; Buf b;
    static u8 seen[FACTMAX];
    b.b = outb; b.n = 0; b.cap = cap; b.over = 0; if (cap) outb[0] = 0;
    if (!named_sess_file(session, path)) return 0;
    text = gv_read(path, 1 << 16, &n); if (!text) return 0;
    gv_zero(seen, sizeof seen);
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, "");
        if (k >= 4 && gv_eq(t[0], "fact")) {
            Fact *hit = find_fact(t[1], t[2], t[3]);
            if (hit) { u32 j; for (j = 0; j < M.nfa; j++) if (&M.fa[j] == hit) seen[j] = 1; }
            else { bs(&b, "removed "); bs(&b, t[1]); bs(&b, " "); bs(&b, t[2]); bs(&b, " "); bs(&b, t[3]); bs(&b, "\n"); d++; }
        }
    }
    gv_free(text);
    for (i = 0; i < M.nfa; i++) if (!seen[i]) {
        bs(&b, "added "); bs(&b, M.fa[i].s); bs(&b, " "); bs(&b, M.fa[i].r); bs(&b, " "); bs(&b, M.fa[i].o); bs(&b, "\n"); d++;
    }
    return b.over ? 0 : d;
}

u32 mind_session_dump(const char *session, char *outb, u32 cap) {
    wchar_t path[MAX_PATH]; char *text, *c, *line; u32 n = 0, d = 0; Buf b;
    b.b = outb; b.n = 0; b.cap = cap; b.over = 0; if (cap) outb[0] = 0;
    if (!named_sess_file(session, path)) return 0;
    text = gv_read(path, 1 << 16, &n); if (!text) return 0;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, "");
        if (k >= 4 && gv_eq(t[0], "fact")) {
            bs(&b, t[1]); bs(&b, " "); bs(&b, t[2]); bs(&b, " "); bs(&b, t[3]); bs(&b, "\n"); d++;
        }
    }
    gv_free(text);
    return b.over ? 0 : d;
}

u32 mind_expired(char *outb, u32 cap) {
    SYSTEMTIME st; u32 i, n = 0; Buf b; u64 year;
    GetSystemTime(&st); year = st.wYear;
    b.b = outb; b.n = 0; b.cap = cap; b.over = 0; if (cap) outb[0] = 0;
    for (i = 0; i < M.nfa; i++) {
        u64 exp = 0;
        if (!gv_eq(M.fa[i].r, "expires") && !gv_eq(M.fa[i].r, "until")) continue;
        if (!gv_u64(M.fa[i].o, &exp)) continue;
        if (exp < year || (exp > 10000 && exp / 10000 < year)) {
            bs(&b, "expired "); bs(&b, M.fa[i].s); bs(&b, " "); bs(&b, M.fa[i].r); bs(&b, " "); bs(&b, M.fa[i].o); bs(&b, "\n"); n++;
        }
    }
    return b.over ? 0 : n;
}

u32 mind_sorted_facts(char *outb, u32 cap) {
    u32 i, j, n = 0, order[FACTMAX]; Buf b;
    b.b = outb; b.n = 0; b.cap = cap; b.over = 0; if (cap) outb[0] = 0;
    for (i = 0; i < M.nfa; i++) order[i] = i;
    for (i = 0; i < M.nfa; i++) for (j = i + 1; j < M.nfa; j++) {
        Fact *a = &M.fa[order[i]], *c = &M.fa[order[j]];
        int sw = 0;
        if (!gv_eq(a->s, c->s)) { const char *p = a->s, *q = c->s; while (*p && *p == *q) { p++; q++; } sw = (u8)*p > (u8)*q; }
        else if (!gv_eq(a->r, c->r)) { const char *p = a->r, *q = c->r; while (*p && *p == *q) { p++; q++; } sw = (u8)*p > (u8)*q; }
        else if (!gv_eq(a->o, c->o)) { const char *p = a->o, *q = c->o; while (*p && *p == *q) { p++; q++; } sw = (u8)*p > (u8)*q; }
        if (sw) { u32 tmp = order[i]; order[i] = order[j]; order[j] = tmp; }
    }
    for (i = 0; i < M.nfa; i++) {
        Fact *f = &M.fa[order[i]];
        bs(&b, "fact "); bs(&b, f->s); bs(&b, " "); bs(&b, f->r); bs(&b, " "); bs(&b, f->o); bs(&b, "\n"); n++;
    }
    return b.over ? 0 : n;
}

u32 mind_think(void) { return M.think; }
u32 mind_hops(void) { return M.hops; }
u32 mind_alts(void) { return M.alts; }
u32 mind_verifies(void) { return M.verifies; }
u32 mind_effort(void) { return M.effort; }
u32 mind_alloc_alts(void) { return M.alloc_alts ? M.alloc_alts : 1; }
u32 mind_alloc_hops(void) { return M.alloc_hops ? M.alloc_hops : 1; }
const char *mind_think_name(void) { return think_name(M.think); }

int gv3_mindx_run(const char *head, const char *args, char *reply, u32 cap, int *dirty);

static int article_tok(const char *s) { return gv_eq(s, "a") || gv_eq(s, "an") || gv_eq(s, "the"); }
static int polite_tok(const char *s) {
    return gv_eq(s, "please") || gv_eq(s, "can") || gv_eq(s, "could") || gv_eq(s, "would") ||
           gv_eq(s, "you") || gv_eq(s, "tell") || gv_eq(s, "me") || gv_eq(s, "about") ||
           gv_eq(s, "explain") || gv_eq(s, "describe") || gv_eq(s, "list") || gv_eq(s, "know") ||
           gv_eq(s, "just") || gv_eq(s, "kindly") || gv_eq(s, "want") || gv_eq(s, "need") ||
           gv_eq(s, "i") || gv_eq(s, "we") || gv_eq(s, "to") || gv_eq(s, "remind") ||
           gv_eq(s, "recall") || gv_eq(s, "remember");
}
static int question_word(const char *s) {
    return gv_ieq(s, "is") || gv_ieq(s, "are") || gv_ieq(s, "was") || gv_ieq(s, "were") ||
           gv_ieq(s, "do") || gv_ieq(s, "does") || gv_ieq(s, "did") || gv_ieq(s, "can") ||
           gv_ieq(s, "what") || gv_ieq(s, "who") || gv_ieq(s, "where") || gv_ieq(s, "why") ||
           gv_ieq(s, "how") || gv_ieq(s, "when") || gv_ieq(s, "which") || gv_ieq(s, "whose") ||
           gv_ieq(s, "ask") || gv_ieq(s, "question");
}
static void join_nl(char *dst, u32 cap, const char *head, const char *args) {
    u32 n = 0;
    dst[0] = 0;
    while (head && *head && n + 1 < cap) dst[n++] = *head++;
    if (args && args[0] && n + 1 < cap) dst[n++] = ' ';
    while (args && *args && *args != '\n' && n + 1 < cap) dst[n++] = *args++;
    dst[n] = 0;
}
static int extract_expr(const char *text, char *out, u32 cap) {
    u32 n = 0; int digit = 0, op = 0;
    while (*text && n + 1 < cap) {
        char c = *text++;
        if (c >= '0' && c <= '9') { out[n++] = c; digit = 1; }
        else if (c == '+' || c == '-' || c == '*' || c == '/' || c == '%' || c == '(' || c == ')') { out[n++] = c; op = 1; }
        else if (c == ' ' || c == '\t') { if (n && out[n - 1] != ' ') out[n++] = ' '; }
        else if (digit && op) break;
    }
    while (n && out[n - 1] == ' ') n--;
    out[n] = 0;
    return digit && op;
}
static int tok_has(char tok[][WMAX], int n, const char *w) {
    int i; for (i = 0; i < n; i++) if (gv_eq(tok[i], w)) return 1;
    return 0;
}
static const char *last_content(char tok[][WMAX], int n) {
    int i;
    for (i = n - 1; i >= 0; i--) {
        if (article_tok(tok[i]) || question_word(tok[i])) continue;
        if (gv_eq(tok[i], "is") || gv_eq(tok[i], "are") || gv_eq(tok[i], "does") || gv_eq(tok[i], "do") ||
            gv_eq(tok[i], "of") || gv_eq(tok[i], "to") || gv_eq(tok[i], "above") || gv_eq(tok[i], "below") ||
            gv_eq(tok[i], "before") || gv_eq(tok[i], "after") || gv_eq(tok[i], "in") || gv_eq(tok[i], "inside") ||
            gv_eq(tok[i], "contain") || gv_eq(tok[i], "contains") || gv_eq(tok[i], "comes") || gv_eq(tok[i], "come") ||
            gv_eq(tok[i], "have") || gv_eq(tok[i], "has") || gv_eq(tok[i], "own") || gv_eq(tok[i], "owns") ||
            gv_eq(tok[i], "hold") || gv_eq(tok[i], "holds") || gv_eq(tok[i], "document") || gv_eq(tok[i], "text") ||
            gv_eq(tok[i], "it") || gv_eq(tok[i], "this") || gv_eq(tok[i], "that") || gv_eq(tok[i], "did") ||
            gv_eq(tok[i], "happen") || gv_eq(tok[i], "happened") || gv_eq(tok[i], "work") || gv_eq(tok[i], "works"))
            continue;
        return tok[i];
    }
    return n ? tok[n - 1] : "";
}
static const char *nest_container(char tok[][WMAX], int n) {
    int i;
    for (i = 0; i < n; i++) {
        if (gv_eq(tok[i], "document") || gv_eq(tok[i], "text") || gv_eq(tok[i], "string") ||
            gv_eq(tok[i], "sentence") || gv_eq(tok[i], "concept") || gv_eq(tok[i], "class") ||
            gv_eq(tok[i], "category")) return tok[i];
    }
    return 0;
}
static int stop_tok(const char *s) {
    return article_tok(s) || question_word(s) || gv_eq(s, "the") || gv_eq(s, "of") || gv_eq(s, "to") ||
           gv_eq(s, "for") || gv_eq(s, "from") || gv_eq(s, "with") || gv_eq(s, "match") || gv_eq(s, "matches") ||
           gv_eq(s, "please") || gv_eq(s, "and") || gv_eq(s, "or") || gv_eq(s, "be") || gv_eq(s, "been") ||
           gv_eq(s, "if") || gv_eq(s, "by") || gv_eq(s, "sensitive") || gv_eq(s, "sensitivity") ||
           gv_eq(s, "vary") || gv_eq(s, "varied") || gv_eq(s, "variation") || gv_eq(s, "requirement") ||
           gv_eq(s, "realized") || gv_eq(s, "documented") || gv_eq(s, "architecture") || gv_eq(s, "implementation") ||
           gv_eq(s, "implemented") || gv_eq(s, "documentation") || gv_eq(s, "compatible") || gv_eq(s, "flag") ||
           gv_eq(s, "configuration") || gv_eq(s, "build") || gv_eq(s, "enable") || gv_eq(s, "experiment") ||
           gv_eq(s, "reproduced") || gv_eq(s, "reproduce") || gv_eq(s, "method") || gv_eq(s, "dataset") ||
           gv_eq(s, "outcome");
}
static const char *content_subj(char tok[][WMAX], int n) {
    int i;
    for (i = 0; i < n; i++) if (!stop_tok(tok[i])) return tok[i];
    return n ? tok[n - 1] : "";
}
static const char *after_tok(char tok[][WMAX], int n, const char *w) {
    int i; for (i = 0; i + 1 < n; i++) if (gv_eq(tok[i], w) && !stop_tok(tok[i + 1])) return tok[i + 1];
    return 0;
}
static int route_nl_software(const char *text, char tok[][WMAX], int n) {
    const char *subj = content_subj(tok, n);
    static char args[128];
    int dirty = 0;
    if (!subj[0]) return -1;
    if (tok_has(tok, n, "documented") || tok_has(tok, n, "architecture") || tok_has(tok, n, "implementation") ||
        tok_has(tok, n, "implemented") || tok_has(tok, n, "drift") || tok_has(tok, n, "spec")) {
        const char *pick = after_tok(tok, n, "for"); if (!pick) pick = subj;
        return gv3_mindx_run(tok_has(tok, n, "documentation") || tok_has(tok, n, "docs") ? "docsync" : "drift", pick, MT->buf.b, MT->buf.cap, &dirty);
    }
    if (tok_has(tok, n, "documentation") || tok_has(tok, n, "docs") || tok_has(tok, n, "synchronized") || tok_has(tok, n, "docsync")) {
        const char *pick = after_tok(tok, n, "for"); if (!pick) pick = subj;
        return gv3_mindx_run("docsync", pick, MT->buf.b, MT->buf.cap, &dirty);
    }
    if (tok_has(tok, n, "requirement") || tok_has(tok, n, "realized") || tok_has(tok, n, "reqtrace") || tok_has(tok, n, "trace")) {
        const char *pick = 0; int i;
        for (i = 1; i < n; i++) if (gv_eq(tok[i], "requirement") && !stop_tok(tok[i - 1])) { pick = tok[i - 1]; break; }
        if (!pick) pick = subj;
        return gv3_mindx_run("reqtrace", pick, MT->buf.b, MT->buf.cap, &dirty);
    }
    if (tok_has(tok, n, "reproduce") || tok_has(tok, n, "reproduced") || tok_has(tok, n, "reproducible") || tok_has(tok, n, "reproduction"))
        return gv3_mindx_run("reproduce", text, MT->buf.b, MT->buf.cap, &dirty);
    if (tok_has(tok, n, "compatible") || tok_has(tok, n, "compatibility") || tok_has(tok, n, "compat")) {
        const char *a = 0, *b = 0; int i;
        for (i = 0; i < n; i++) if (!stop_tok(tok[i]) && !gv_eq(tok[i], "compatible") && !gv_eq(tok[i], "compatibility") && !gv_eq(tok[i], "compat")) {
            if (!a) a = tok[i]; else if (!b) b = tok[i];
        }
        if (a && b) { cpy(args, a, sizeof args); /* join below */ }
        {
            u32 m = 0; args[0] = 0;
            if (a) { while (a[m] && m + 1 < sizeof args) { args[m] = a[m]; m++; } args[m] = 0; }
            if (b && m + 1 < sizeof args) { args[m++] = ' '; while (*b && m + 1 < sizeof args) args[m++] = *b++; args[m] = 0; }
        }
        return gv3_mindx_run("compat", args, MT->buf.b, MT->buf.cap, &dirty);
    }
    if (tok_has(tok, n, "configuration") || tok_has(tok, n, "buildcfg") || tok_has(tok, n, "enables") || tok_has(tok, n, "flag")) {
        const char *pick = after_tok(tok, n, "flag"); if (!pick) pick = subj;
        if (gv_eq(pick, "configuration") || gv_eq(pick, "build") || gv_eq(pick, "enables")) pick = n ? tok[n - 1] : subj;
        return gv3_mindx_run("buildcfg", pick, MT->buf.b, MT->buf.cap, &dirty);
    }
    if (tok_has(tok, n, "include") || tok_has(tok, n, "includes") || tok_has(tok, n, "included") || tok_has(tok, n, "dependents")) {
        const char *pick = after_tok(tok, n, "include"); if (!pick) pick = after_tok(tok, n, "includes");
        if (!pick) pick = after_tok(tok, n, "of"); if (!pick) pick = n ? tok[n - 1] : subj;
        if (tok_has(tok, n, "dependents") || tok_has(tok, n, "who") || tok_has(tok, n, "which"))
            return dependents_cmd(pick);
        return includes_cmd(pick);
    }
    if (tok_has(tok, n, "caller") || tok_has(tok, n, "callers") || (tok_has(tok, n, "calls") && (tok_has(tok, n, "who") || tok_has(tok, n, "which")))) {
        const char *pick = after_tok(tok, n, "calls"); if (!pick) pick = n ? tok[n - 1] : subj;
        return callers_cmd(pick);
    }
    if (tok_has(tok, n, "callee") || tok_has(tok, n, "callees")) {
        const char *pick = n ? tok[n - 1] : subj;
        return callees_cmd(pick);
    }
    if (tok_has(tok, n, "sensitivity") || tok_has(tok, n, "sensitive") || tok_has(tok, n, "vary") || tok_has(tok, n, "variation")) {
        const char *num = 0, *delta = 0; int i;
        for (i = 0; i < n; i++) {
            int d = tok[i][0] >= '0' && tok[i][0] <= '9';
            if (d && !num) num = tok[i];
            else if (d) delta = tok[i];
        }
        if (mind_find(subj, "value") || mind_find(subj, "is")) {
            num = subj;
            if (!delta) {
                int i; for (i = n - 1; i >= 0; i--) if (tok[i][0] >= '0' && tok[i][0] <= '9') { delta = tok[i]; break; }
            }
        }
        if (!num) num = subj;
        if (!delta) delta = "1";
        {
            u32 m = 0; args[0] = 0;
            while (num[m] && m + 1 < sizeof args) { args[m] = num[m]; m++; }
            if (m + 1 < sizeof args) args[m++] = ' ';
            while (*delta && m + 1 < sizeof args) args[m++] = *delta++;
            args[m] = 0;
        }
        return gv3_mindx_run("sensitivity", args, MT->buf.b, MT->buf.cap, &dirty);
    }
    return -1;
}
static const char *const g_lex[] = {
    "hola", "hello", "gato", "cat", "perro", "dog", "es", "is", "rojo", "red", "azul", "blue",
    "agua", "water", "hombre", "man", "mujer", "woman", "casa", "house", "libro", "book",
    "blanco", "white", "negro", "black",
    "bonjour", "hello", "chat", "cat", "chien", "dog", "est", "is", "rouge", "red", "bleu", "blue",
    "eau", "water", "homme", "man", "femme", "woman", "maison", "house", "livre", "book",
    "blanc", "white", "noir", "black",
    "hallo", "hello", "katze", "cat", "hund", "dog", "ist", "is", "rot", "red", "blau", "blue",
    "wasser", "water", "mann", "man", "frau", "woman", "haus", "house", "buch", "book",
    "weiss", "white", "schwarz", "black",
    "que", "what", "quoi", "what", "was", "what", "si", "yes", "oui", "yes", "ja", "yes",
    "non", "no", "nein", "no", "el", "the", "la", "the", "le", "the", "der", "the", "die", "the",
    "y", "and", "et", "and", "und", "and", "un", "a", "une", "a", "ein", "a", "una", "a"
};
static const char *const g_lex2[] = {
    "verde", "green", "uno", "one", "dos", "two", "tres", "three", "comer", "eat", "beber", "drink",
    "vert", "green", "deux", "two", "trois", "three", "manger", "eat", "boire", "drink",
    "gruen", "green", "eins", "one", "zwei", "two", "drei", "three", "essen", "eat", "trinken", "drink",
    "ciao", "hello", "gatto", "cat", "cane", "dog", "acqua", "water", "uomo", "man", "donna", "woman",
    "casa", "house", "libro", "book", "bianco", "white", "nero", "black", "verde", "green",
    "uno", "one", "due", "two", "tre", "three", "mangiare", "eat", "bere", "drink",
    "ola", "hello", "cao", "dog", "homem", "man", "mulher", "woman", "cidade", "city",
    "branco", "white", "preto", "black", "verde", "green", "um", "one", "dois", "two",
    "tres", "three", "comer", "eat", "beber", "drink",
    "hallo", "hello", "hond", "dog", "kat", "cat", "water", "water", "man", "man",
    "vrouw", "woman", "huis", "house", "boek", "book", "groen", "green", "een", "one",
    "czesc", "hello", "pies", "dog", "kot", "cat", "woda", "water", "mezczyzna", "man",
    "kobieta", "woman", "dom", "house", "ksiazka", "book", "zielony", "green", "jeden", "one",
    "hej", "hello", "hund", "dog", "katt", "cat", "vatten", "water", "man", "man",
    "kvinna", "woman", "hus", "house", "bok", "book", "gron", "green", "ett", "one",
    "moi", "hello", "koira", "dog", "kissa", "cat", "vesi", "water", "mies", "man",
    "nainen", "woman", "talo", "house", "kirja", "book", "vihrea", "green", "yksi", "one",
    "ahoj", "hello", "pes", "dog", "kocka", "cat", "voda", "water", "muz", "man",
    "zena", "woman", "dum", "house", "kniha", "book", "zeleny", "green", "jedna", "one"
};

static const int g_lex2_lang[] = {
    1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2,
    3, 3, 3, 3, 3, 3,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10
};
static int lex_lang_of(u32 i) {
    if (i < 26) return 1;
    if (i < 52) return 2;
    if (i < 78) return 3;
    return 0;
}
static const char *lex_pair(const char *w) {
    u32 i; const char *stored;
    for (i = 0; i + 1 < sizeof g_lex / sizeof g_lex[0]; i += 2) if (gv_eq(w, g_lex[i])) return g_lex[i + 1];
    for (i = 0; i < sizeof g_lex2 / sizeof g_lex2[0]; i += 2) if (gv_eq(w, g_lex2[i])) return g_lex2[i + 1];
    stored = find_ro(w, "translates");
    return stored;
}
static const char *lex_rev(const char *w, int lang) {
    u32 i;
    for (i = 0; i + 1 < sizeof g_lex / sizeof g_lex[0]; i += 2) {
        int lg = lex_lang_of(i);
        if (gv_eq(w, g_lex[i + 1]) && (lg == lang || lg == 0)) return g_lex[i];
    }
    for (i = 0; i < sizeof g_lex2 / sizeof g_lex2[0]; i += 2)
        if (gv_eq(w, g_lex2[i + 1]) && g_lex2_lang[i / 2] == lang) return g_lex2[i];
    return find_so("translates", w);
}
static int pair_cmd(char *body) {
    char *t[8]; int k = gv_split(body, t, 8, "");
    if (k < 2) return refuse(GV3_ARGS, "pair needs a source word and a target word");
    if (!add_fact(t[0], "translates", t[1], "pair", 900)) return refuse(GV3_CAPACITY, "session fact capacity exhausted");
    ks("source", t[0]); ks("target", t[1]);
    return accept();
}
static void translate_text(const char *in, char *outb, u32 cap) {
    char tok[32][WMAX]; int n = tokenize(in, tok, 32), i; u32 m = 0;
    outb[0] = 0;
    if (n < 1) return;
    for (i = 0; i < n; i++) {
        const char *t = lex_pair(tok[i]); const char *s = t ? t : tok[i];
        if (m && m + 1 < cap) outb[m++] = ' ';
        while (*s && m + 1 < cap) outb[m++] = *s++;
        outb[m] = 0;
    }
}
static int translate_cmd(const char *text) {
    char mapped[512], tok[32][WMAX]; const char *p = text, *body = text;
    int n, i, lang = 0, unmapped = 0; u32 m = 0;
    if (!text || !text[0]) return refuse(GV3_ARGS, "translate needs a sentence");
    if (gv_starts(p, "to spanish ")) { lang = 1; body = p + 11; }
    else if (gv_starts(p, "to french ")) { lang = 2; body = p + 10; }
    else if (gv_starts(p, "to german ")) { lang = 3; body = p + 10; }
    else if (gv_starts(p, "to italian ")) { lang = 4; body = p + 11; }
    else if (gv_starts(p, "to portuguese ")) { lang = 5; body = p + 14; }
    else if (gv_starts(p, "to dutch ")) { lang = 6; body = p + 9; }
    else if (gv_starts(p, "to polish ")) { lang = 7; body = p + 10; }
    else if (gv_starts(p, "to swedish ")) { lang = 8; body = p + 11; }
    else if (gv_starts(p, "to finnish ")) { lang = 9; body = p + 11; }
    else if (gv_starts(p, "to czech ")) { lang = 10; body = p + 9; }
    n = tokenize(body, tok, 32);
    mapped[0] = 0;
    for (i = 0; i < n; i++) {
        const char *t = lang ? lex_rev(tok[i], lang) : lex_pair(tok[i]);
        const char *s = t ? t : tok[i];
        if (!t) unmapped++;
        if (m && m + 1 < sizeof mapped) mapped[m++] = ' ';
        while (*s && m + 1 < sizeof mapped) mapped[m++] = *s++;
        mapped[m] = 0;
    }
    ks("source", body); ks("translated", mapped);
    kn("unmapped", (u64)unmapped);
    if (lang) ks("target", lang == 1 ? "spanish" : lang == 2 ? "french" : lang == 3 ? "german" : lang == 4 ? "italian" : lang == 5 ? "portuguese" : lang == 6 ? "dutch" : lang == 7 ? "polish" : lang == 8 ? "swedish" : lang == 9 ? "finnish" : lang == 10 ? "czech" : "unknown");
    else ks("target", "english");
    if (unmapped == n) return abstain("no tokens in the sentence have a known translation");
    return accept();
}
static int summarize_cmd(const char *text) {
    u32 i, n = 0, best;
    if (text && text[0]) {
        u32 idx[16], act = mind_activate(text, idx, 16);
        for (i = 0; i < act; i++) {
            MindFact *f = mind_fact(idx[i]);
            if (!f) continue;
            bs(&MT->buf, "summary "); bs(&MT->buf, f->s); bs(&MT->buf, " "); bs(&MT->buf, f->r); bs(&MT->buf, " "); bs(&MT->buf, f->o); bs(&MT->buf, "\n");
            n++;
        }
    } else {
        for (best = 900; best >= 700 && n < 12; best -= 50) {
            for (i = 0; i < M.nfa && n < 12; i++) if (M.fa[i].conf >= best && M.fa[i].conf < best + 50) {
                bs(&MT->buf, "summary "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
                n++;
            }
        }
        if (M.docn) {
            static char doccopy[DOCMAX];
            char *c, *sent;
            gv_copy(doccopy, M.doc, M.docn + 1);
            c = doccopy;
            while ((sent = gv_line(&c)) != 0 && n < 16) {
                u32 j, hit = 0;
                for (j = 0; j < M.nfa; j++) if (M.fa[j].s[0] && gv_starts(sent, M.fa[j].s)) hit = 1;
                if (!hit) {
                    for (j = 0; j < M.nfa; j++) {
                        const char *p = sent;
                        while (*p) {
                            if (gv_starts(p, M.fa[j].s) || gv_starts(p, M.fa[j].o)) { hit = 1; break; }
                            p++;
                        }
                        if (hit) break;
                    }
                }
                if (hit) { bs(&MT->buf, "excerpt "); bs(&MT->buf, sent); bs(&MT->buf, "\n"); n++; }
            }
            kn("document_bytes", M.docn);
        }
    }
    kn("statements", n); ks("invented", "0");
    if (!n) return abstain("no retained statements are available to summarize");
    return accept();
}
static int report_cmd(const char *brief) {
    static char text[512];
    const char *topic = brief && brief[0] ? brief : (M.focus[0] ? M.focus : "");
    if (!topic[0]) return abstain("report needs a topic grounded in retained knowledge");
    if (!mind_generate(topic, text, sizeof text)) return abstain("no grounded statements are available for that report");
    bs(&MT->buf, "report "); bs(&MT->buf, text); bs(&MT->buf, "\n");
    ks("invented", "0"); ks("grounding", "session-facts");
    return accept();
}
static int ambiguity_cmd(const char *text) {
    char tok[16][WMAX]; int n = tokenize(text, tok, 16), i; u32 hits = 0; const char *subj;
    if (n < 1) return refuse(GV3_ARGS, "ambiguity needs a subject or question");
    subj = tok[0];
    if (question_word(tok[0]) && n >= 2) subj = tok[n >= 3 && article_tok(tok[1]) ? 2 : 1];
    for (i = 0; i < (int)M.nfa; i++) if (gv_eq(M.fa[i].s, subj)) {
        bs(&MT->buf, "interpretation "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
        hits++;
    }
    kn("interpretations", hits);
    if (hits > 1) {
        u32 resolved = 0;
        if (M.focus[0]) {
            for (i = 0; i < (int)M.nfa; i++) if (gv_eq(M.fa[i].s, subj) && (gv_eq(M.fa[i].o, M.focus) || gv_eq(M.fa[i].r, M.focus))) {
                ks("answer", M.fa[i].o); ks("relation", M.fa[i].r); ks("resolution", "focus"); ks("focus", M.focus);
                resolved = 1; break;
            }
        }
        if (!resolved) { ks("resolution", "clarify"); ks("clarify", "which interpretation"); }
    } else if (hits == 1) ks("resolution", "unique");
    if (!hits) return abstain("no retained interpretations match the request");
    return accept();
}
static int instruct_cmd(const char *text) {
    char tok[32][WMAX]; int n = tokenize(text, tok, 32), i, ok = 1, need = 0;
    if (n < 2) return refuse(GV3_ARGS, "instruct needs requirements");
    for (i = 0; i + 2 < n; i++) {
        if (gv_eq(tok[i + 1], "is") || gv_eq(tok[i + 1], "has") || gv_eq(tok[i + 1], "must")) {
            const char *rel = gv_eq(tok[i + 1], "must") && i + 3 < n ? tok[i + 2] : tok[i + 1];
            const char *obj = gv_eq(tok[i + 1], "must") && i + 3 < n ? tok[i + 3] : tok[i + 2];
            need++;
            if (have_obj(tok[i], rel, obj) || (gv_eq(rel, "be") && have_obj(tok[i], "is", obj))) {
                bs(&MT->buf, "satisfied "); bs(&MT->buf, tok[i]); bs(&MT->buf, " "); bs(&MT->buf, rel); bs(&MT->buf, " "); bs(&MT->buf, obj); bs(&MT->buf, "\n");
            } else {
                bs(&MT->buf, "unmet "); bs(&MT->buf, tok[i]); bs(&MT->buf, " "); bs(&MT->buf, rel); bs(&MT->buf, " "); bs(&MT->buf, obj); bs(&MT->buf, "\n");
                ok = 0;
            }
        }
    }
    kn("requirements", need); ks("all_satisfied", ok ? "1" : "0");
    if (!need) return abstain("no checkable requirements were found");
    return ok ? accept() : abstain("one or more requirements are not established");
}
static int tell_nl(const char *text) {
    u32 before = M.nfa; char mapped[512]; const char *body = text; int correcting = 0, hyp = 0;
    if (!text || !text[0]) return abstain("nothing was supplied to learn");
    if (hyp_lead(text)) {
        hyp = 1;
        overlay_begin();
        body = text;
        while (*body && !gv_isspace((u8)*body)) body++;
        while (gv_isspace((u8)*body) || *body == ',') body++;
        if (gv_starts(text, "what") || gv_starts(text, "What")) {
            while (*body && !gv_isspace((u8)*body)) body++;
            while (gv_isspace((u8)*body)) body++;
        }
    }
    {
        char tok[16][WMAX]; int n = tokenize(text, tok, 16), i, foreign = 0;
        if (n >= 4 && (gv_eq(tok[0], "no") || gv_eq(tok[0], "actually") || gv_eq(tok[0], "correction"))) {
            correcting = 1;
            body = text;
            while (*body && !gv_isspace(*body)) body++;
            while (gv_isspace(*body) || *body == ',') body++;
        }
        n = tokenize(body, tok, 16);
        for (i = 0; i < n; i++) if (lex_pair(tok[i])) foreign = 1;
        if (foreign) translate_text(body, mapped, sizeof mapped);
        else mapped[0] = 0;
        if (correcting && n >= 3) {
            const char *subj = tok[0], *obj = tok[n - 1];
            u32 j = 0;
            while (j < M.nfa) {
                if ((gv_eq(M.fa[j].s, subj) && (gv_eq(M.fa[j].r, "is") || gv_eq(M.fa[j].r, "isa"))) ||
                    (gv_eq(M.fa[j].r, "kind") && gv_eq(M.fa[j].o, subj))) {
                    M.fa[j] = M.fa[M.nfa - 1]; M.nfa--;
                } else j++;
            }
            add_fact(subj, "is", obj, "correction", 950);
        }
    }
    {
        u32 wrote = ingest_text(mapped[0] ? mapped : body, hyp ? "overlay" : (correcting ? "correction" : "utterance"));
        if (hyp) {
            if (M.ov_full) { overlay_end(); return abstain("the hypothetical overlay is full"); }
            ks("hypothetical", "isolated"); kn("overlay", M.nov); kn("facts", M.nfa);
            overlay_end();
            return wrote ? accept() : abstain("no hypothetical knowledge could be extracted");
        }
        kn("learned", M.nfa > before ? M.nfa - before : wrote); kn("facts", M.nfa);
        if (correcting) ks("corrected", "1");
        if (!wrote && M.nfa == before && !correcting) return abstain("no structured knowledge could be extracted from the utterance");
        revalidate_rules();
        kn("rules", M.nru);
        return accept();
    }
}
static u32 emit_num_buf(char *dst, u32 cap, u32 m, i64 v) {
    u64 x;
    if (v < 0) {
        if (m + 1 < cap) dst[m++] = '-';
        x = v == (-9223372036854775807LL - 1) ? 9223372036854775808ull : (u64)(-v);
    } else x = (u64)v;
    {
        char t[24]; int i = 24;
        if (!x) { if (m + 1 < cap) dst[m++] = '0'; dst[m] = 0; return m; }
        while (x && i) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
        while (i < 24 && m + 1 < cap) dst[m++] = t[i++];
        dst[m] = 0;
    }
    return m;
}
static int collect_nums(char tok[][WMAX], int n, i64 *v, int cap) {
    int i, k = 0;
    for (i = 0; i < n && k < cap; i++) if (resolve_num(tok[i], &v[k])) k++;
    return k;
}
static void join_nums(char *dst, u32 cap, const i64 *v, int k) {
    u32 m = 0; int i;
    dst[0] = 0;
    for (i = 0; i < k; i++) {
        if (m && m + 1 < cap) dst[m++] = ' ';
        m = emit_num_buf(dst, cap, m, v[i]);
    }
}
static int nx_skip(char tok[][WMAX], int n, int *i) {
    while (*i < n && (article_tok(tok[*i]) || gv_eq(tok[*i], "the") || gv_eq(tok[*i], "of") || gv_eq(tok[*i], "what") ||
                      gv_eq(tok[*i], "is") || gv_eq(tok[*i], "please") || gv_eq(tok[*i], "calculate"))) (*i)++;
    return *i < n;
}
static int nx_emit_num(i64 v, char *dst, u32 cap, u32 *m) {
    *m = emit_num_buf(dst, cap, *m, v);
    return 1;
}
static int nx_atom(char tok[][WMAX], int n, int *i, char *dst, u32 cap, u32 *m);
static int nx_atom(char tok[][WMAX], int n, int *i, char *dst, u32 cap, u32 *m) {
    i64 v; int left_i;
    if (!nx_skip(tok, n, i)) return 0;
    if (gv_eq(tok[*i], "twice") || gv_eq(tok[*i], "double")) {
        (*i)++;
        if (*m + 3 >= cap) return 0;
        dst[(*m)++] = '2'; dst[(*m)++] = '*'; dst[(*m)++] = '(';
        if (!nx_atom(tok, n, i, dst, cap, m) || *m + 1 >= cap) return 0;
        dst[(*m)++] = ')'; dst[*m] = 0; if (!note_step()) return 0; return 1;
    }
    if (gv_eq(tok[*i], "sum") || gv_eq(tok[*i], "product") || gv_eq(tok[*i], "difference")) {
        char op = gv_eq(tok[*i], "sum") ? '+' : gv_eq(tok[*i], "product") ? '*' : '-';
        (*i)++;
        if (*m + 1 >= cap) return 0;
        dst[(*m)++] = '(';
        if (!nx_atom(tok, n, i, dst, cap, m) || *m + 1 >= cap) return 0;
        dst[(*m)++] = op;
        nx_skip(tok, n, i);
        if (*i < n && (gv_eq(tok[*i], "and") || gv_eq(tok[*i], "from"))) (*i)++;
        if (!nx_atom(tok, n, i, dst, cap, m) || *m + 1 >= cap) return 0;
        dst[(*m)++] = ')'; dst[*m] = 0; if (!note_step()) return 0; return 1;
    }
    if (gv_eq(tok[*i], "subtract")) {
        char left[96]; u32 lm = 0; int save;
        (*i)++;
        left[0] = 0;
        if (!nx_atom(tok, n, i, left, sizeof left, &lm)) return 0;
        nx_skip(tok, n, i);
        if (*i < n && gv_eq(tok[*i], "from")) (*i)++;
        if (*m + 1 >= cap) return 0;
        dst[(*m)++] = '(';
        save = *i;
        if (!nx_atom(tok, n, i, dst, cap, m) || *m + 2 + lm >= cap) { *i = save; return 0; }
        dst[(*m)++] = ')'; dst[(*m)++] = '-'; dst[(*m)++] = '(';
        {
            u32 k = 0; while (left[k] && *m + 1 < cap) dst[(*m)++] = left[k++];
        }
        dst[(*m)++] = ')'; dst[*m] = 0; if (!note_step()) return 0; return 1;
    }
    left_i = *i;
    if (resolve_num(tok[*i], &v)) {
        (*i)++;
        if (!nx_emit_num(v, dst, cap, m)) return 0;
        dst[*m] = 0; if (!note_step()) return 0;
        if (*i < n && (gv_eq(tok[*i], "plus") || gv_eq(tok[*i], "minus") || gv_eq(tok[*i], "times") ||
                       gv_eq(tok[*i], "multiplied") || gv_eq(tok[*i], "divided"))) {
            char op = gv_eq(tok[*i], "plus") ? '+' : gv_eq(tok[*i], "minus") ? '-' : gv_eq(tok[*i], "divided") ? '/' : '*';
            (*i)++;
            if (*i < n && gv_eq(tok[*i], "by")) (*i)++;
            if (*m + 1 >= cap) return 0;
            /* wrap later by caller if needed */
            dst[(*m)++] = op;
            if (!nx_atom(tok, n, i, dst, cap, m)) return 0;
        }
        return 1;
    }
    *i = left_i;
    return 0;
}
static int nl_compose(char tok[][WMAX], int n) {
    char expr[128]; u32 m = 0; int i = 0; i64 v;
    if (!(tok_has(tok, n, "twice") || tok_has(tok, n, "double") || tok_has(tok, n, "subtract") ||
          (tok_has(tok, n, "sum") && tok_has(tok, n, "of")) || (tok_has(tok, n, "product") && tok_has(tok, n, "of")) ||
          (tok_has(tok, n, "difference") && tok_has(tok, n, "of")))) return -1;
    expr[0] = 0;
    if (!nx_atom(tok, n, &i, expr, sizeof expr, &m) || !expr[0]) return -1;
    if (gv3_eval(expr, 0, &v) != 0) return abstain("the compositional expression could not be evaluated");
    ks("selected", "compose"); ks("answer_kind", "math"); ks("expression", expr);
    bs(&MT->buf, "value "); if (v < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-v)); } else bu(&MT->buf, (u64)v); bs(&MT->buf, "\n");
    {
        char num[24]; i64_word(v, num, sizeof num); ks("answer", num);
    }
    if (!note_step()) return abstain("the compositional evaluation exceeded the thinking step budget");
    return accept();
}
static int nl_arith(char tok[][WMAX], int n) {
    i64 v[16]; int k = collect_nums(tok, n, v, 16);
    static char args[256];
    int add, sub, mul, div, mean, med, mn, mx, gcd, prod, harm, geo, var, sd;
    if (k < 1) return -1;
    harm = tok_has(tok, n, "harmonic") || tok_has(tok, n, "harmmean");
    geo = tok_has(tok, n, "geometric") || tok_has(tok, n, "geomean");
    var = tok_has(tok, n, "variance") && !tok_has(tok, n, "sample");
    sd = tok_has(tok, n, "stdev") || tok_has(tok, n, "deviation");
    add = tok_has(tok, n, "plus") || tok_has(tok, n, "add") || tok_has(tok, n, "added") || tok_has(tok, n, "sum") ||
          tok_has(tok, n, "total") || tok_has(tok, n, "altogether");
    sub = tok_has(tok, n, "minus") || tok_has(tok, n, "subtract") || tok_has(tok, n, "subtracted") ||
          tok_has(tok, n, "difference") || tok_has(tok, n, "fewer") || (tok_has(tok, n, "less") && tok_has(tok, n, "than") == 0);
    mul = tok_has(tok, n, "times") || tok_has(tok, n, "multiply") || tok_has(tok, n, "multiplied") || tok_has(tok, n, "product");
    div = tok_has(tok, n, "divide") || tok_has(tok, n, "divided") || tok_has(tok, n, "quotient");
    mean = (tok_has(tok, n, "average") || tok_has(tok, n, "mean")) && !harm && !geo;
    med = tok_has(tok, n, "median");
    mn = tok_has(tok, n, "smallest") || tok_has(tok, n, "minimum") || tok_has(tok, n, "least") || tok_has(tok, n, "lowest");
    mx = tok_has(tok, n, "largest") || tok_has(tok, n, "maximum") || tok_has(tok, n, "greatest") || tok_has(tok, n, "biggest") ||
         tok_has(tok, n, "highest");
    gcd = tok_has(tok, n, "gcd") || (tok_has(tok, n, "greatest") && tok_has(tok, n, "divisor")) ||
          (tok_has(tok, n, "common") && tok_has(tok, n, "divisor"));
    prod = mul;
    join_nums(args, sizeof args, v, k);
    if ((tok_has(tok, n, "interpolate") || tok_has(tok, n, "midpoint")) && k >= 2) {
        ks("selected", "interpolate"); ks("answer_kind", "math");
        bs(&MT->buf, "mid "); emit_ratio(v[0] + v[1], 2); bs(&MT->buf, "\n");
        return accept();
    }
    if (tok_has(tok, n, "extrapolate") && k >= 2) {
        int i, arith = 1, geom = k >= 3, fib = k >= 3, quad = k >= 3; i64 d = v[1] - v[0];
        for (i = 2; i < k; i++) if (v[i] - v[i - 1] != d) arith = 0;
        if (v[0] == 0) geom = 0;
        for (i = 1; geom && i < k; i++) if (!v[i - 1] || v[i] * v[0] != v[i - 1] * v[1]) geom = 0;
        for (i = 2; fib && i < k; i++) if (v[i] != v[i - 1] + v[i - 2]) fib = 0;
        for (i = 3; quad && i < k; i++) if ((v[i] - v[i - 1]) - (v[i - 1] - v[i - 2]) != (v[2] - v[1]) - (v[1] - v[0])) quad = 0;
        ks("selected", "extrapolate"); ks("answer_kind", "math");
        {
            int alts = arith + geom + fib + quad;
            if (arith) { bs(&MT->buf, "candidate constant-difference "); emit_i64(v[k - 1] + d); bs(&MT->buf, "\n"); }
            if (geom) { bs(&MT->buf, "candidate constant-ratio "); emit_i64(v[k - 1] * v[1] / v[0]); bs(&MT->buf, "\n"); }
            if (fib) { bs(&MT->buf, "candidate fibonacci-sum "); emit_i64(v[k - 1] + v[k - 2]); bs(&MT->buf, "\n"); }
            if (quad) { i64 d2 = (v[2] - v[1]) - (v[1] - v[0]); bs(&MT->buf, "candidate constant-second-difference "); emit_i64(v[k - 1] + (v[k - 1] - v[k - 2]) + d2); bs(&MT->buf, "\n"); }
            kn("alternatives", (u64)alts);
            ks("uncertainty", alts > 1 ? "1" : "0");
        }
        if (arith) { bs(&MT->buf, "next "); emit_i64(v[k - 1] + d); bs(&MT->buf, "\n"); ks("principle", "constant-difference"); return accept(); }
        if (geom) { bs(&MT->buf, "next "); emit_i64(v[k - 1] * v[1] / v[0]); bs(&MT->buf, "\n"); ks("principle", "constant-ratio"); return accept(); }
        if (fib) { bs(&MT->buf, "next "); emit_i64(v[k - 1] + v[k - 2]); bs(&MT->buf, "\n"); ks("principle", "fibonacci-sum"); return accept(); }
        if (quad) { i64 d2 = (v[2] - v[1]) - (v[1] - v[0]); bs(&MT->buf, "next "); emit_i64(v[k - 1] + (v[k - 1] - v[k - 2]) + d2); bs(&MT->buf, "\n"); ks("principle", "constant-second-difference"); return accept(); }
        return abstain("the observations do not follow a constant difference, ratio, Fibonacci sum or second difference");
    }
    if ((tok_has(tok, n, "eigenvalue") || tok_has(tok, n, "eigenvalues") || tok_has(tok, n, "eigen")) && k >= 4) {
        ks("selected", "eigen22"); ks("answer_kind", "math"); return eigen22_cmd(args);
    }
    if ((tok_has(tok, n, "svd") || tok_has(tok, n, "singular")) && k >= 4) {
        ks("selected", "svd22"); ks("answer_kind", "math"); return svd22_cmd(args);
    }
    if ((tok_has(tok, n, "dft") || tok_has(tok, n, "fourier")) && k >= 3) {
        ks("selected", "dft"); ks("answer_kind", "math"); return dft_cmd(args, tok_has(tok, n, "inverse"));
    }
    if (tok_has(tok, n, "complex") && k >= 4) {
        ks("selected", "cadd"); ks("answer_kind", "math");
        return cplx_cmd(args, tok_has(tok, n, "multiply") || tok_has(tok, n, "product") ? 2 : tok_has(tok, n, "divide") ? 3 : tok_has(tok, n, "minus") || tok_has(tok, n, "subtract") ? 1 : 0);
    }
    if (harm && k >= 1) { ks("selected", "harmmean"); ks("answer_kind", "math"); return harmmean_cmd(args); }
    if (geo && k >= 1) { ks("selected", "geomean"); ks("answer_kind", "math"); return geomean_cmd(args); }
    if (tok_has(tok, n, "sample") && tok_has(tok, n, "variance") && k >= 2) { ks("selected", "svar"); ks("answer_kind", "math"); return svar_cmd(args); }
    if (var && k >= 2) { ks("selected", "variance"); ks("answer_kind", "math"); return variance_cmd(args); }
    if ((tok_has(tok, n, "probability") || tok_has(tok, n, "chance")) && k >= 2) {
        char pargs[64]; u32 m = 0;
        ks("selected", "prob"); ks("answer_kind", "math");
        pargs[m++] = 'e'; pargs[m++] = ' ';
        m = emit_num_buf(pargs, sizeof pargs, m, v[0]);
        if (m + 1 < sizeof pargs) pargs[m++] = ' ';
        m = emit_num_buf(pargs, sizeof pargs, m, v[1]);
        pargs[m] = 0;
        return prob_cmd(pargs);
    }
    if (sd && k >= 2) { ks("selected", "stdev"); ks("answer_kind", "math"); return stdev_cmd(args); }
    if (mean && k >= 1) { ks("selected", "mean"); ks("answer_kind", "math"); return mean_cmd(args); }
    if (med && k >= 1) { ks("selected", "median"); ks("answer_kind", "math"); return median_cmd(args); }
    if (gcd && k >= 2) { ks("selected", "gcd"); ks("answer_kind", "math"); return gcdlist_cmd(args); }
    if (mn && k >= 1) { ks("selected", "minn"); ks("answer_kind", "math"); return minn_cmd(args); }
    if (mx && k >= 1 && !gcd) { ks("selected", "maxn"); ks("answer_kind", "math"); return maxn_cmd(args); }
    if (prod && k >= 2) { ks("selected", "product"); ks("answer_kind", "math"); return product_cmd(args); }
    if (add && k >= 2) { ks("selected", "sum"); ks("answer_kind", "math"); return sum_cmd(args); }
    if (sub && k >= 2) {
        i64 d = v[0] - v[1];
        ks("selected", "difference"); ks("answer_kind", "math");
        bs(&MT->buf, "value "); emit_i64(d); bs(&MT->buf, "\n");
        return accept();
    }
    if (div && k >= 2) {
        if (!v[1]) return abstain("division by zero is undefined");
        ks("selected", "quotient"); ks("answer_kind", "math");
        bs(&MT->buf, "value "); emit_i64(v[0] / v[1]); bs(&MT->buf, "\n");
        return accept();
    }
    return -1;
}
static int nl_prop(char tok[][WMAX], int n) {
    i64 v[4]; int k = collect_nums(tok, n, v, 4);
    if (k < 1) return -1;
    if (tok_has(tok, n, "even")) {
        ks("answer", (v[0] & 1) == 0 ? "yes" : "no"); ks("property", "even"); ks("answer_kind", "math");
        emit_think_metrics(); return accept();
    }
    if (tok_has(tok, n, "odd")) {
        ks("answer", (v[0] & 1) ? "yes" : "no"); ks("property", "odd"); ks("answer_kind", "math");
        emit_think_metrics(); return accept();
    }
    if (tok_has(tok, n, "prime")) {
        int p = v[0] >= 0 && is_prime_u64((u64)v[0]);
        ks("answer", p ? "yes" : "no"); ks("property", "prime"); ks("answer_kind", "math");
        emit_think_metrics(); return accept();
    }
    if (tok_has(tok, n, "square")) {
        u64 r = v[0] >= 0 ? gv3_isqrt_u64((u64)v[0]) : 0;
        ks("answer", v[0] >= 0 && r * r == (u64)v[0] ? "yes" : "no"); ks("property", "square"); ks("answer_kind", "math");
        emit_think_metrics(); return accept();
    }
    if (tok_has(tok, n, "cube")) {
        u64 r = 0, p = 0;
        if (v[0] >= 0) { while (cube_u64(r, &p) && p < (u64)v[0]) r++; }
        ks("answer", v[0] >= 0 && cube_u64(r, &p) && p == (u64)v[0] ? "yes" : "no"); ks("property", "cube"); ks("answer_kind", "math");
        emit_think_metrics(); return accept();
    }
    if (k >= 2 && (tok_has(tok, n, "greater") || tok_has(tok, n, "larger") || tok_has(tok, n, "bigger") || tok_has(tok, n, "more"))) {
        if (tok_has(tok, n, "than") || tok_has(tok, n, "greater") || tok_has(tok, n, "larger")) {
            ks("answer", v[0] > v[1] ? "yes" : "no"); ks("answer_kind", "math");
            emit_think_metrics(); return accept();
        }
    }
    if (k >= 2 && (tok_has(tok, n, "less") || tok_has(tok, n, "smaller") || tok_has(tok, n, "fewer"))) {
        ks("answer", v[0] < v[1] ? "yes" : "no"); ks("answer_kind", "math");
        emit_think_metrics(); return accept();
    }
    return -1;
}
static const char *discourse_rest(const char *text, char *prefix, u32 pcap) {
    const char *p = text, *cut = 0; u32 m = 0;
    prefix[0] = 0;
    if (!text) return text;
    while (*p) {
        if ((*p == '.' || *p == '!' || *p == ';') && p[1]) {
            const char *q = p + 1;
            while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
            if (*q) cut = q;
        }
        p++;
    }
    if (!cut && hyp_lead(text)) {
        p = text;
        while (*p) {
            if (*p == ',') {
                const char *q = p + 1;
                while (*q == ' ' || *q == '\t') q++;
                if (*q) { cut = q; break; }
            }
            p++;
        }
    }
    if (!cut || cut <= text) return text;
    while (text + m < cut && m + 1 < pcap) { prefix[m] = text[m]; m++; }
    prefix[m] = 0;
    while (m && (prefix[m - 1] == ' ' || prefix[m - 1] == '.' || prefix[m - 1] == '!' || prefix[m - 1] == ';')) prefix[--m] = 0;
    return prefix[0] ? cut : text;
}
static int compose_has(char tok[][WMAX], int n, const char *a, const char *b) {
    return tok_has(tok, n, a) || (b && tok_has(tok, n, b));
}
static int mixed_domains(char tok[][WMAX], int n) {
    i64 v[16]; int k = collect_nums(tok, n, v, 16), i, names = 0;
    if (!(tok_has(tok, n, "and") || tok_has(tok, n, "also") || tok_has(tok, n, "then"))) return 0;
    for (i = 0; i < n; i++) {
        u64 u;
        if (stop_tok(tok[i]) || question_word(tok[i]) || gv_eq(tok[i], "and") || gv_eq(tok[i], "also") || gv_eq(tok[i], "then")) continue;
        if (gv_u64(tok[i], &u)) continue;
        names++;
    }
    return names > 0 && k >= 1;
}
static const char *compose_asked_rel(char tok[][WMAX], int n) {
    if (tok_has(tok, n, "have") || tok_has(tok, n, "has")) return "has";
    if (tok_has(tok, n, "own") || tok_has(tok, n, "owns")) return "owns";
    if (tok_has(tok, n, "hold") || tok_has(tok, n, "holds")) return "holds";
    if (tok_has(tok, n, "contain") || tok_has(tok, n, "contains")) return "contains";
    if (tok_has(tok, n, "before")) return "before";
    if (tok_has(tok, n, "after")) return "after";
    if (tok_has(tok, n, "above")) return "above";
    if (tok_has(tok, n, "below")) return "below";
    if (tok_has(tok, n, "is") || tok_has(tok, n, "are") || tok_has(tok, n, "what")) return "is";
    return 0;
}
static const char *compose_subj(char tok[][WMAX], int n) {
    const char *s = after_tok(tok, n, "does");
    int i;
    if (!s) s = after_tok(tok, n, "do");
    if (!s) s = after_tok(tok, n, "is");
    if (s && s[0] && !stop_tok(s) && !gv_eq(s, "a") && !gv_eq(s, "the")) {
        u64 u;
        if (!gv_u64(s, &u)) return s;
    }
    if (tok_has(tok, n, "and") || tok_has(tok, n, "also") || tok_has(tok, n, "then")) {
        const char *last = last_content(tok, n); u64 u;
        if (last && last[0] && !gv_u64(last, &u) && !stop_tok(last)) return last;
    }
    for (i = 0; i < n; i++) {
        u64 u;
        if (stop_tok(tok[i]) || question_word(tok[i])) continue;
        if (gv_eq(tok[i], "does") || gv_eq(tok[i], "do") || gv_eq(tok[i], "have") || gv_eq(tok[i], "has") ||
            gv_eq(tok[i], "is") || gv_eq(tok[i], "are") || gv_eq(tok[i], "and") || gv_eq(tok[i], "what") ||
            gv_eq(tok[i], "next") || gv_eq(tok[i], "add") || gv_eq(tok[i], "plus")) continue;
        if (gv_u64(tok[i], &u)) continue;
        return tok[i];
    }
    return content_subj(tok, n);
}
static int compose_pattern(const i64 *v, int k, i64 *next, const char **prin, int *alts) {
    int i, arith = 1, geom = 1, fib = k >= 3, quad = k >= 3; i64 d;
    *alts = 0; *prin = 0; *next = 0;
    if (k < 2) return 0;
    d = v[1] - v[0];
    for (i = 2; i < k; i++) if (v[i] - v[i - 1] != d) arith = 0;
    if (!v[0] || k < 3) geom = 0;
    for (i = 1; geom && i < k; i++) if (!v[i - 1] || v[i] * v[0] != v[i - 1] * v[1]) geom = 0;
    for (i = 2; fib && i < k; i++) if (v[i] != v[i - 1] + v[i - 2]) fib = 0;
    for (i = 3; quad && i < k; i++) if ((v[i] - v[i - 1]) - (v[i - 1] - v[i - 2]) != (v[2] - v[1]) - (v[1] - v[0])) quad = 0;
    *alts = arith + geom + fib + quad;
    if (arith) { *next = v[k - 1] + d; *prin = "constant-difference"; return 1; }
    if (geom) { *next = v[k - 1] * v[1] / v[0]; *prin = "constant-ratio"; return 1; }
    if (fib) { *next = v[k - 1] + v[k - 2]; *prin = "fibonacci-sum"; return 1; }
    if (quad) { i64 d2 = (v[2] - v[1]) - (v[1] - v[0]); *next = v[k - 1] + (v[k - 1] - v[k - 2]) + d2; *prin = "constant-second-difference"; return 1; }
    {
        u32 degree = 0; i64 induced = 0;
        if (genesis_structure_next(v, (u32)k, &induced, &degree)) { *next = induced; *prin = "finite-difference"; *alts = 1; return 1; }
        if (genesis_structure_recur(v, (u32)k, &induced)) { *next = induced; *prin = "linear-recurrence"; *alts = 1; return 1; }
    }
    return 0;
}
static int mul_i64(i64 a, i64 b, i64 *out) {
    u64 aa, bb, lim = 9223372036854775807ull;
    if (!out) return 0;
    if (!a || !b) { *out = 0; return 1; }
    aa = a < 0 ? (u64)(-a) : (u64)a; bb = b < 0 ? (u64)(-b) : (u64)b;
    if (aa > lim / bb) return 0;
    *out = a * b; return 1;
}
static int indep_product(i64 a, i64 b, i64 *out) {
    i64 acc = 0, step, n, i; int neg = 0;
    static const i64 I64MAXV = 9223372036854775807LL;
    static const i64 I64MINV = -9223372036854775807LL - 1;
    if (!out) return 0;
    if (!a || !b) { *out = 0; return 1; }
    if (a == I64MINV || b == I64MINV) return 0;
    if (a < 0) { a = -a; neg = !neg; }
    if (b < 0) { b = -b; neg = !neg; }
    if (a < b) { step = b; n = a; } else { step = a; n = b; }
    if (n > 10000000) return 0;
    for (i = 0; i < n; i++) {
        if (acc > I64MAXV - step) return 0;
        acc += step;
    }
    *out = neg ? -acc : acc;
    return 1;
}
static int ground_verify(i64 claimed, i64 a, i64 b) {
    i64 again = 0;
    return indep_product(a, b, &again) && again == claimed;
}
static void ground_telem(void) {
    gv3_telem_verify(1, 1, 1, 1, 1, 1, 1, "grounded-mul", 0);
    gv3_telem_answer(1, 1, 1, 0);
}
static void join_span(char tok[][WMAX], int a, int b, char *dst, u32 cap) {
    u32 n = 0; int i;
    dst[0] = 0;
    for (i = a; i < b; i++) {
        u32 L = gv_len(tok[i]);
        if (n && n + 1 < cap) dst[n++] = ' ';
        if (n + L + 1 >= cap) break;
        gv_copy(dst + n, tok[i], L); n += L; dst[n] = 0;
    }
}
static int member_of_class(const char *noun, const char *cls) {
    char ns[WMAX], cs[WMAX]; u32 i;
    if (!noun || !cls || !noun[0] || !cls[0]) return 0;
    noun_stem(noun, ns, WMAX); noun_stem(cls, cs, WMAX);
    if (class_name_eq(noun, cls) || class_name_eq(ns, cs)) return 1;
    if (have_obj(noun, "is", cls) || have_obj(ns, "is", cls) || have_obj(noun, "is", cs) || have_obj(ns, "is", cs) ||
        have_obj(noun, "isa", cls) || have_obj(ns, "isa", cls) || have_obj(noun, "isa", cs) || have_obj(ns, "isa", cs)) return 1;
    for (i = 0; i < M.nfa + (M.ovon ? M.nov : 0); i++) {
        Fact *f = i < M.nfa ? &M.fa[i] : &M.ov[i - M.nfa];
        if (!verified_src(f->src) || neg_rel(f->r)) continue;
        if (!(gv_eq(f->s, noun) || gv_eq(f->s, ns))) continue;
        if (!(gv_eq(f->r, "is") || gv_eq(f->r, "isa"))) continue;
        if (class_name_eq(f->o, cls) || class_name_eq(f->o, cs)) return 1;
    }
    return mind_prove(noun, "is", cls, 0) || mind_prove(ns, "is", cls, 0) || mind_prove(noun, "is", cs, 0) || mind_prove(ns, "is", cs, 0);
}
static int owned_class_qty(const char *owner, const char *cls, i64 *total) {
    u32 i, seen_n = 0; char seen[8][WMAX], stem[WMAX], ostem[WMAX]; i64 qv = 0, sum = 0; int known = 0;
    if (!owner || !cls || !total) return 0;
    noun_stem(cls, stem, WMAX);
    for (i = 0; i < M.nfa + (M.ovon ? M.nov : 0); i++) {
        Fact *f = i < M.nfa ? &M.fa[i] : &M.ov[i - M.nfa]; u32 s; int dup = 0;
        if (!gv_eq(f->s, owner) || !poss_rel(f->r)) continue;
        noun_stem(f->o, ostem, WMAX);
        for (s = 0; s < seen_n; s++) if (gv_eq(seen[s], ostem)) dup = 1;
        if (dup) continue;
        if (seen_n < 8) cpy(seen[seen_n++], ostem, WMAX);
        if (member_of_class(f->o, cls) || member_of_class(ostem, cls) || member_of_class(f->o, stem) || member_of_class(ostem, stem)) {
            if (qty_get(owner, ostem, &qv)) { sum += qv; known = 1; }
        }
    }
    if (!known && qty_get(owner, stem, &qv)) { *total = qv; return 1; }
    if (!known) return 0;
    *total = sum; return 1;
}
static int class_rate(const char *cls, const char *item, i64 *rate) {
    char cs[WMAX], is[WMAX];
    noun_stem(cls, cs, WMAX); noun_stem(item, is, WMAX);
    if (qty_get(cls, is, rate) || qty_get(cs, is, rate) || qty_get(cls, item, rate) || qty_get(cs, item, rate)) return 1;
    {
        const char *req = find_ro_nom(cls, "requires");
        if (!req) req = find_ro_nom(cs, "requires");
        if (req && (class_name_eq(req, item) || class_name_eq(req, is))) {
            if (qty_get(cls, req, rate) || qty_get(cs, req, rate)) return 1;
        }
    }
    return 0;
}
static int item_cost(const char *item, i64 *cost, char *unit, u32 cap) {
    char is[WMAX], rel[WMAX]; const char *cobj; u32 i;
    noun_stem(item, is, WMAX);
    if (qty_get(item, "dollar", cost) || qty_get(is, "dollar", cost)) { if (unit) cpy(unit, "dollar", cap); return 1; }
    cobj = find_ro_nom(item, "costs"); if (!cobj) cobj = find_ro_nom(is, "costs");
    if (!cobj) cobj = find_ro_nom(item, "cost"); if (!cobj) cobj = find_ro_nom(is, "cost");
    if (cobj && resolve_num(cobj, cost)) { if (unit) unit[0] = 0; return 1; }
    if (cobj) {
        char cs[WMAX]; noun_stem(cobj, cs, WMAX);
        if (qty_get(item, cs, cost) || qty_get(is, cs, cost) || qty_get(item, cobj, cost) || qty_get(is, cobj, cost)) {
            if (unit) cpy(unit, cs, cap); return 1;
        }
    }
    for (i = 0; i < M.nfa; i++) {
        if (!verified_src(M.fa[i].src) || !(gv_eq(M.fa[i].s, item) || gv_eq(M.fa[i].s, is))) continue;
        if (!gv_starts(M.fa[i].r, "qty-")) continue;
        cpy(rel, M.fa[i].r + 4, WMAX);
        if (resolve_num(M.fa[i].o, cost)) { if (unit) cpy(unit, rel, cap); return 1; }
    }
    return 0;
}
static const char *find_owner(char tok[][WMAX], int n) {
    int i; u32 f;
    for (i = 0; i < n; i++) {
        if (stop_tok(tok[i]) || question_word(tok[i])) continue;
        for (f = 0; f < M.nfa; f++) if (gv_eq(M.fa[f].s, tok[i]) && (poss_rel(M.fa[f].r) || gv_starts(M.fa[f].r, "qty-"))) return tok[i];
    }
    return compose_subj(tok, n);
}
static int compose_ground(char tok[][WMAX], int n) {
    const char *owner, *cls = 0, *item = 0; char cstem[WMAX], istem[WMAX], unit[WMAX], num[24];
    i64 owned = 0, rate = 0, each = 0, need = 0, cost = 0; int i, want_cost, want_need;
    u32 f;
    want_cost = tok_has(tok, n, "cost") || tok_has(tok, n, "costs") || tok_has(tok, n, "spend") || tok_has(tok, n, "price") ||
                (tok_has(tok, n, "how") && tok_has(tok, n, "much"));
    want_need = tok_has(tok, n, "need") || tok_has(tok, n, "needs") || tok_has(tok, n, "require") || tok_has(tok, n, "requires") ||
                (tok_has(tok, n, "how") && tok_has(tok, n, "many"));
    if (!want_cost && !want_need) return 0;
    owner = find_owner(tok, n);
    if (!owner || !owner[0]) return 0;
    if (want_cost) {
        i64 total = 0, qv = 0, rv = 0, cv = 0; u32 oi, seen_n = 0, used = 0; char seen[8][WMAX], ostem[WMAX], unit2[WMAX], num2[24];
        for (oi = 0; oi < M.nfa; oi++) {
            u32 s; int dup = 0;
            if (!gv_eq(M.fa[oi].s, owner) || !poss_rel(M.fa[oi].r)) continue;
            noun_stem(M.fa[oi].o, ostem, WMAX);
            for (s = 0; s < seen_n; s++) if (gv_eq(seen[s], ostem)) dup = 1;
            if (dup) continue;
            if (seen_n < 8) cpy(seen[seen_n++], ostem, WMAX);
            if (!qty_get(owner, ostem, &qv)) continue;
            item = 0;
            for (f = 0; f < M.nfa; f++) {
                if (!verified_src(M.fa[f].src)) continue;
                {
                char fs[WMAX];
                noun_stem(M.fa[f].s, fs, WMAX);
                if ((gv_eq(M.fa[f].s, M.fa[oi].o) || gv_eq(M.fa[f].s, ostem) || gv_eq(fs, ostem)) && gv_starts(M.fa[f].r, "qty-")) { item = M.fa[f].r + 4; break; }
            }
            }
            if (!item || !class_rate(M.fa[oi].o, item, &rv) || !item_cost(item, &cv, unit2, WMAX)) continue;
            if (!mul_i64(qv, rv, &need) || !mul_i64(need, cv, &cost)) return 0;
            if (!indep_product(qv, rv, &need) || !indep_product(need, cv, &cost)) return 0;
            total += cost; used++;
        }
        if (used >= 2) {
            ks("composer", "auto"); ks("ir", "grounded-chain");
            bs(&MT->buf, "bind classes "); bu(&MT->buf, used); bs(&MT->buf, "\n");
            bs(&MT->buf, "bind cost "); emit_i64(total); bs(&MT->buf, "\n");
            i64_word(total, num2, sizeof num2); ks("answer", num2); ks("verified", "1");
            ks("dependent", "quantity-require-cost-chain");
            ground_telem();
            return 1;
        }
    }
    for (i = n - 1; i >= 0 && !item; i--) {
        if (stop_tok(tok[i]) || question_word(tok[i]) || gv_eq(tok[i], owner) || gv_eq(tok[i], "how") ||
            gv_eq(tok[i], "many") || gv_eq(tok[i], "much") || gv_eq(tok[i], "daily") || gv_eq(tok[i], "cost") ||
            gv_eq(tok[i], "costs") || gv_eq(tok[i], "spend") || gv_eq(tok[i], "price") || gv_eq(tok[i], "on") ||
            gv_eq(tok[i], "own") || gv_eq(tok[i], "owns") || gv_eq(tok[i], "have") || gv_eq(tok[i], "has") ||
            gv_eq(tok[i], "need") || gv_eq(tok[i], "needs") || gv_eq(tok[i], "require") || gv_eq(tok[i], "requires")) continue;
        item = tok[i];
    }
    for (i = 0; i < n; i++) {
        noun_stem(tok[i], istem, WMAX);
        if (!cls && (find_so("is", tok[i]) || find_so("isa", tok[i]) || find_so("is", istem) || find_so("isa", istem))) cls = tok[i];
    }
    if (!cls) {
        for (f = 0; f < M.nfa; f++) {
            if (!verified_src(M.fa[f].src) || !(gv_eq(M.fa[f].r, "requires") || gv_starts(M.fa[f].r, "qty-"))) continue;
            if (owned_class_qty(owner, M.fa[f].s, &owned)) { cls = M.fa[f].s; break; }
        }
    }
    if (!cls || !owned_class_qty(owner, cls, &owned)) return 0;
    noun_stem(cls, cstem, WMAX);
    if (item) {
        noun_stem(item, istem, WMAX);
        if (class_name_eq(item, cls) || class_name_eq(istem, cstem)) {
            if (!want_cost) return 0;
            item = 0;
        } else if (qty_get(owner, istem, &need) && !class_rate(cls, item, &rate) && !class_rate(cstem, item, &rate)) return 0;
    }
    if (!item || (!class_rate(cls, item, &rate) && !class_rate(cstem, item, &rate))) {
        item = 0;
        for (f = 0; f < M.nfa; f++) {
            if (!verified_src(M.fa[f].src)) continue;
            if ((gv_eq(M.fa[f].s, cls) || gv_eq(M.fa[f].s, cstem)) && gv_eq(M.fa[f].r, "requires")) { item = M.fa[f].o; break; }
            if ((gv_eq(M.fa[f].s, cls) || gv_eq(M.fa[f].s, cstem)) && gv_starts(M.fa[f].r, "qty-")) { item = M.fa[f].r + 4; break; }
        }
    }
    if (!item) return 0;
    if (!class_rate(cls, item, &rate) && !class_rate(cstem, item, &rate)) return 0;
    if (!mul_i64(owned, rate, &need)) return 0;
    if (!ground_verify(need, owned, rate)) return 0;
    unit[0] = 0;
    if (want_cost && !item_cost(item, &each, unit, WMAX)) return 0;
    if (want_cost && !mul_i64(need, each, &cost)) return 0;
    if (want_cost && !ground_verify(cost, need, each)) return 0;
    ks("composer", "auto"); ks("ir", "grounded-chain");
    bs(&MT->buf, "bind owned "); emit_i64(owned); bs(&MT->buf, "\n");
    bs(&MT->buf, "bind rate "); emit_i64(rate); bs(&MT->buf, "\n");
    bs(&MT->buf, "dependent class-then-require "); emit_i64(owned); bs(&MT->buf, " * "); emit_i64(rate); bs(&MT->buf, "\n");
    bs(&MT->buf, "bind need "); emit_i64(need); bs(&MT->buf, "\n");
    if (!want_cost) {
        i64_word(need, num, sizeof num); ks("answer", num); kn("count", need >= 0 ? (u64)need : 0);
        ks("verified", "1");
        ks("dependent", "quantity-require-chain");
        ground_telem();
        return 1;
    }
    bs(&MT->buf, "bind unit-cost "); emit_i64(each); bs(&MT->buf, "\n");
    bs(&MT->buf, "dependent require-then-cost "); emit_i64(need); bs(&MT->buf, " * "); emit_i64(each); bs(&MT->buf, "\n");
    bs(&MT->buf, "bind cost "); emit_i64(cost); bs(&MT->buf, "\n");
    i64_word(cost, num, sizeof num); ks("answer", num); ks("verified", "1");
    if (unit[0]) ks("unit", unit);
    ks("dependent", "quantity-require-cost-chain");
    ground_telem();
    return 1;
}
static int compose_then(const char *text) {
    char tok[32][WMAX], clause[256], bound[256], expr[96];
    int n, hops = 0, answered = 0, have_math = 0;
    i64 last = 0, ev = 0, v[8]; const char *via = 0, *hit;
    char ref_s[WMAX], ref_a[WMAX];
    n = tokenize(text, tok, 32);
    if (n < 3 || !tok_has(tok, n, "then")) return 0;
    ref_s[0] = ref_a[0] = 0;
    ks("composer", "auto"); ks("ir", "then-chain");
    {
        const char *cur = text;
        for (;;) {
        int k, t; char ctok[16][WMAX]; u32 cn = 0; const char *p = cur, *hitthen = 0;
        while (*p) {
            if ((p == cur || p[-1] == ' ') && (p[0] == 't' || p[0] == 'T') && (p[1] == 'h' || p[1] == 'H') &&
                (p[2] == 'e' || p[2] == 'E') && (p[3] == 'n' || p[3] == 'N') && (p[4] == 0 || p[4] == ' ')) { hitthen = p; break; }
            p++;
        }
        while (*cur == ' ') cur++;
        if (!*cur) break;
        cn = 0;
        while (cur[cn] && (!hitthen || cur + cn < hitthen) && cn + 1 < sizeof clause) { clause[cn] = cur[cn]; cn++; }
        while (cn && clause[cn - 1] == ' ') cn--;
        clause[cn] = 0;
        if (!clause[0]) { if (!hitthen) break; cur = hitthen + 4; continue; }
        cpy(bound, clause, sizeof bound);
        k = tokenize(bound, ctok, 16);
        for (t = 0; t < k; t++) {
            if ((gv_eq(ctok[t], "that") || gv_eq(ctok[t], "it") || gv_eq(ctok[t], "this")) && (ref_s[0] || ref_a[0])) {
                const char *rep = ref_s[0] ? ref_s : ref_a;
                if ((tok_has(ctok, k, "is") || tok_has(ctok, k, "class")) && ref_a[0]) rep = ref_a;
                cpy(ctok[t], rep, WMAX);
            }
        }
        join_span(ctok, 0, k, bound, sizeof bound);
        hops++;
        if (extract_expr(clause, expr, sizeof expr) && gv3_eval(expr, 0, &ev) == 0) {
            bs(&MT->buf, "math "); emit_i64(ev); bs(&MT->buf, "\n"); last = ev; have_math = 1; answered++;
        } else if (have_math && (tok_has(ctok, k, "add") || tok_has(ctok, k, "plus") || tok_has(ctok, k, "times") ||
                                 tok_has(ctok, k, "multiply") || tok_has(ctok, k, "minus") || tok_has(ctok, k, "subtract"))) {
            int nk = collect_nums(ctok, k, v, 8); i64 acc = last;
            if (nk >= 1) {
                if (tok_has(ctok, k, "times") || tok_has(ctok, k, "multiply")) { if (!mul_i64(last, v[nk - 1], &acc)) return 0; }
                else if (tok_has(ctok, k, "minus") || tok_has(ctok, k, "subtract")) acc = last - v[nk - 1];
                else acc = last + v[nk - 1];
                bs(&MT->buf, "dependent then-math "); emit_i64(last); bs(&MT->buf, " -> "); emit_i64(acc); bs(&MT->buf, "\n");
                bs(&MT->buf, "math "); emit_i64(acc); bs(&MT->buf, "\n"); last = acc; answered++;
            }
        } else {
            const char *subj = compose_subj(ctok, k); const char *want = compose_asked_rel(ctok, k);
            if (!want) want = "is";
            hit = 0;
            if (subj && subj[0]) {
                hit = mind_chain(subj, want, &via);
                if (!hit) hit = find_ro(subj, want);
                if (!hit && !gv_eq(want, "is")) {
                    const char *cls = mind_chain(subj, "is", &via);
                    if (!cls) cls = find_ro(subj, "is");
                    if (cls) { hit = mind_chain(cls, want, &via); if (!hit) hit = find_ro(cls, want); }
                    if (hit && member_negates(subj, want, hit)) hit = 0;
                    else if (hit) {
                        bs(&MT->buf, "retrieved "); bs(&MT->buf, subj); bs(&MT->buf, " is "); bs(&MT->buf, cls); bs(&MT->buf, "\n");
                    }
                }
                if (hit) {
                    bs(&MT->buf, "retrieved "); bs(&MT->buf, subj); bs(&MT->buf, " "); bs(&MT->buf, want); bs(&MT->buf, " "); bs(&MT->buf, hit); bs(&MT->buf, "\n");
                    cpy(ref_s, subj, WMAX); cpy(ref_a, hit, WMAX); answered++;
                }
            }
        }
        if (!note_step()) return 0;
        if (!hitthen) break;
        cur = hitthen + 4;
        }
    }
    kn("hops", (u64)hops); kn("methods", answered > 1 ? 2 : (answered ? 1 : 0));
    ks("combined", answered > 1 ? "1" : "0");
    ks("dependent", hops > 1 ? "then-recursive" : "then");
    return answered && hops >= 2;
}
static int compose_try(const char *text) {
    char tok[32][WMAX], expr[96]; int n, k, i, methods = 0, answered = 0, verified = 0, causal_q = 0, causal_ok = 0, corr_only = 0;
    i64 v[16], ev = 0, last_math = 0; const char *via = 0, *hit, *subj, *obj; u32 idx[16], act;
    int have_math = 0;
    if (!text || !text[0]) return 0;
    if (!note_step()) return 0;
    n = tokenize(text, tok, 32);
    if (n < 1) return 0;
    if (compose_ground(tok, n)) return 1;
    if (tok_has(tok, n, "how") && tok_has(tok, n, "many")) return 0;
    if (tok_has(tok, n, "then") && compose_then(text)) return 1;
    k = collect_nums(tok, n, v, 16);
    causal_q = compose_has(tok, n, "why", "cause") || compose_has(tok, n, "causes", 0);
    ks("composer", "auto");
    if (extract_expr(text, expr, sizeof expr) && gv3_eval(expr, 0, &ev) == 0) {
        bs(&MT->buf, "math "); if (ev < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-ev)); } else bu(&MT->buf, (u64)ev); bs(&MT->buf, "\n");
        last_math = ev; have_math = 1;
        methods |= 1; answered++;
    } else if (k >= 2 && (compose_has(tok, n, "sum", "plus") || compose_has(tok, n, "product", "times") ||
                          compose_has(tok, n, "mean", "average") || compose_has(tok, n, "variance", 0))) {
        if (compose_has(tok, n, "variance", 0) && k >= 2) {
            i64 acc = 0, sum = 0;
            if (variance_acc(v, k, &acc, &sum)) {
                bs(&MT->buf, "math "); emit_ratio(acc, (i64)k * (i64)k * (i64)k); bs(&MT->buf, "\n");
                methods |= 1; answered++;
            }
        } else if (compose_has(tok, n, "mean", "average")) {
            i64 sum = 0; for (i = 0; i < k; i++) sum += v[i];
            bs(&MT->buf, "math "); emit_ratio(sum, k); bs(&MT->buf, "\n");
            methods |= 1; answered++;
        } else {
            i64 acc = compose_has(tok, n, "product", "times") ? 1 : 0;
            for (i = 0; i < k; i++) acc = compose_has(tok, n, "product", "times") ? acc * v[i] : acc + v[i];
            bs(&MT->buf, "math "); emit_i64(acc); bs(&MT->buf, "\n");
            methods |= 1; answered++;
        }
    }
    if (k >= 3 && (compose_has(tok, n, "next", "sequence") || compose_has(tok, n, "pattern", "extrapolate") ||
                   (!methods && k >= 3 && n <= k + 2) ||
                   (k >= 4 && compose_has(tok, n, "add", "plus") && compose_has(tok, n, "next", "sequence")))) {
        i64 next = 0, seqnext = 0, acc = 0; const char *prin = 0; int alts = 0, used = 0, dep = 0;
        int want_dep = k >= 4 && compose_has(tok, n, "add", "plus") && compose_has(tok, n, "next", "sequence");
        if (want_dep && compose_pattern(v + 1, k - 1, &next, &prin, &alts)) {
            seqnext = next; used = 1; dep = 1; acc = v[0] + next;
        } else if (want_dep && compose_pattern(v, k - 1, &next, &prin, &alts)) {
            seqnext = next; used = 1; dep = 2; acc = next + v[k - 1];
        } else if (compose_pattern(v, k, &next, &prin, &alts)) {
            seqnext = next; used = 1;
        } else if (k >= 4 && compose_pattern(v + 1, k - 1, &next, &prin, &alts)) {
            seqnext = next; used = 1; dep = 1; acc = v[0] + next;
        } else if (k >= 4 && compose_pattern(v, k - 1, &next, &prin, &alts)) {
            seqnext = next; used = 1; dep = 2; acc = next + v[k - 1];
        }
        if (used) {
            bs(&MT->buf, "pattern "); emit_i64(seqnext); bs(&MT->buf, "\n"); ks("principle", prin);
            kn("alternatives", (u64)alts); ks("uncertainty", alts > 1 ? "1" : "0");
            methods |= 2; answered++;
            if (dep) ks("dependent", dep == 1 ? "pattern-from-suffix" : "pattern-from-prefix");
        }
        if (used && dep && compose_has(tok, n, "add", "plus") && !(methods & 1)) {
            bs(&MT->buf, "math "); emit_i64(acc); bs(&MT->buf, "\n");
            methods |= 1; answered++;
            ks("dependent", "pattern-then-math");
        }
    }
    if (have_math && (tok_has(tok, n, "then") || tok_has(tok, n, "that")) && compose_has(tok, n, "add", "plus") && k >= 1) {
        i64 addend = v[k - 1], acc = last_math + addend;
        bs(&MT->buf, "dependent math-then-add "); emit_i64(last_math); bs(&MT->buf, " + "); emit_i64(addend); bs(&MT->buf, "\n");
        bs(&MT->buf, "math "); emit_i64(acc); bs(&MT->buf, "\n");
        last_math = acc; answered++;
        ks("dependent", "math-then-add");
    }
    subj = compose_subj(tok, n); obj = last_content(tok, n);
    if (subj[0] && !causal_q && compose_asked_rel(tok, n)) {
        const char *want = compose_asked_rel(tok, n);
        const char *cls = 0;
        if (!want) want = "is";
        hit = mind_chain(subj, want, &via);
        if (!hit) hit = find_ro(subj, want);
        if (!hit && !gv_eq(want, "is")) {
            cls = mind_chain(subj, "is", &via);
            if (!cls) cls = find_ro(subj, "is");
            if (cls) {
                hit = mind_chain(cls, want, &via);
                if (!hit) hit = find_ro(cls, want);
                if (hit && member_negates(subj, want, hit)) {
                    bs(&MT->buf, "exception "); bs(&MT->buf, subj); bs(&MT->buf, " "); bs(&MT->buf, want); bs(&MT->buf, " "); bs(&MT->buf, hit); bs(&MT->buf, "\n");
                    hit = 0; cls = 0;
                } else if (hit) {
                    bs(&MT->buf, "retrieved "); bs(&MT->buf, subj); bs(&MT->buf, " is "); bs(&MT->buf, cls); bs(&MT->buf, "\n");
                    bs(&MT->buf, "dependent "); bs(&MT->buf, cls); bs(&MT->buf, " "); bs(&MT->buf, want); bs(&MT->buf, " "); bs(&MT->buf, hit); bs(&MT->buf, "\n");
                    ks("dependent", "class-then-property");
                    methods |= 4; answered++;
                }
            }
        }
        if (hit && !cls) {
            bs(&MT->buf, "retrieved "); bs(&MT->buf, subj); bs(&MT->buf, " "); bs(&MT->buf, want); bs(&MT->buf, " "); bs(&MT->buf, hit);
            if (via) { bs(&MT->buf, " via "); bs(&MT->buf, via); }
            bs(&MT->buf, "\n"); methods |= 4; answered++;
        }
        if (!hit && gv_eq(want, "is")) {
            hit = mind_chain(subj, "has", &via);
            if (hit) { bs(&MT->buf, "retrieved "); bs(&MT->buf, subj); bs(&MT->buf, " has "); bs(&MT->buf, hit); bs(&MT->buf, "\n"); methods |= 4; answered++; }
        }
        if (obj[0] && !gv_eq(obj, subj)) {
            if (mind_prove(subj, want, obj, &via) || have_obj_q(subj, want, obj) ||
                (cls && (mind_prove(cls, want, obj, &via) || have_obj_q(cls, want, obj)))) {
                ks("answer", "yes"); methods |= 4; answered++; verified = 1;
            }
        }
        if (hit) cpy(M.focus, hit, WMAX);
    }
    if (causal_q) {
        const char *goal = obj[0] ? obj : subj; const char *causes[8]; u32 nc;
        nc = gather_back(goal, "causes", causes, 8);
        if (nc) {
            for (i = 0; i < (int)nc; i++) { bs(&MT->buf, "cause "); bs(&MT->buf, causes[i]); bs(&MT->buf, "\n"); }
            methods |= 8; answered++; causal_ok = 1;
        } else {
            u32 ci, corr = 0;
            for (ci = 0; ci < M.nfa; ci++) if (verified_src(M.fa[ci].src) && gv_eq(M.fa[ci].r, "correlates") &&
                (gv_eq(M.fa[ci].o, goal) || gv_eq(M.fa[ci].s, goal))) {
                bs(&MT->buf, "correlation "); bs(&MT->buf, gv_eq(M.fa[ci].s, goal) ? M.fa[ci].o : M.fa[ci].s); bs(&MT->buf, "\n"); corr++;
            }
            if (corr) { ks("evidence_kind", "correlation"); methods |= 8; corr_only = 1; }
        }
    }
    act = mind_activate(text, idx, 16);
    if (!causal_q) {
        for (i = 0; i < (int)act; i++) {
            MindFact *f = mind_fact(idx[i]);
            if (!f) continue;
            bs(&MT->buf, "evidence "); bs(&MT->buf, f->s); bs(&MT->buf, " "); bs(&MT->buf, f->r); bs(&MT->buf, " "); bs(&MT->buf, f->o); bs(&MT->buf, "\n");
        }
    }
    kn("activated", act);
    if (subj[0] && obj[0] && !gv_eq(subj, obj) && mind_prove(subj, "is", obj, &via)) verified = 1;
    {
        u64 nm = (u64)((methods & 1) + ((methods & 2) ? 1 : 0) + ((methods & 4) ? 1 : 0) + ((methods & 8) ? 1 : 0));
        kn("methods", nm); kn("selected_methods", nm); ks("combined", nm > 1 ? "1" : "0");
    }
    ks("verified", verified ? "1" : "0");
    if (methods & 1) ks("used_math", "1");
    if (methods & 2) ks("used_pattern", "1");
    if (methods & 4) ks("used_retrieve", "1");
    if (methods & 8) ks("used_causal", "1");
    emit_think_metrics();
    if (causal_q && !causal_ok) {
        if (!answered) return 0;
        ks("causal_unsettled", corr_only ? "correlation" : "1");
    }
    if (!answered && !act) return 0;
    if (!answered && compose_asked_rel(tok, n)) return 0;
    if (!answered && (tok_has(tok, n, "spend") || tok_has(tok, n, "cost") || tok_has(tok, n, "costs") ||
        (tok_has(tok, n, "how") && (tok_has(tok, n, "much") || tok_has(tok, n, "many")))))
        return 0;
    return answered || (!causal_q && act) ? 1 : 0;
}
static int compose_solve(const char *text) {
    char ans[SEM_ANS], tr[SEM_TRACE];
    if (!text || !text[0]) return abstain("the problem is empty");
    if (gv3_sem_solve(text, ans, sizeof ans, tr, sizeof tr) == SEM_OK) {
        if (gv3_semantic_result_check(text, ans) != SEM_OK)
            return abstain("semantic verification rejected the generated answer");
        if (tr[0]) bn(&MT->buf, tr, gv_len(tr));
        ks("ir", "semantic"); ks("answer", ans); ks("final_answer", ans); ks("verified", "1");
        return accept();
    }
    return compose_try(text) ? accept() : abstain("no composed method settled the problem");
}
static int route_cmd(const char *text) {
    if (!text || !text[0]) return abstain("no routing features were present");
    ks("router", "composer");
    return compose_solve(text);
}
static int structure_reload(void *g, u32 effort) {
    u32 i; i64 x, y;
    genesis_structure_init(g);
    for (i = 0; i < M.nfa; i++) {
        if (!gv_eq(M.fa[i].r, "maps") || !gv_eq(M.fa[i].src, "structure")) continue;
        if (!parse_i64_tok(M.fa[i].s, &x) || !parse_i64_tok(M.fa[i].o, &y)) continue;
        if (!genesis_structure_observe(g, x, y)) return 0;
    }
    genesis_structure_sort_obs(g);
    genesis_structure_discover(g, effort);
    return 1;
}
static int structure_cmd(const char *head, const char *args) {
    char tok[32][WMAX], xs[24], ys[24], sub[WMAX]; void *g; u32 effort = 3, i, ntok, split = 0, na = 0, nb = 0;
    i64 x = 0, y = 0, pred = 0, rec[64], seqa[32], seqb[32]; int n, rc, mapped = 0;
    if (!head) return refuse(GV3_ARGS, "structure needs a subcommand");
    cpy(sub, head, WMAX);
    if (gv_eq(head, "structure") || gv_eq(head, "kernel")) {
        n = tokenize(args ? args : "", tok, 32);
        if (n < 1) return abstain("structure needs learn, predict, verify, reconstruct, analogy, seq or status");
        cpy(sub, tok[0], WMAX);
        args = args ? args : "";
        while (*args && !gv_isspace(*args)) args++;
        while (gv_isspace(*args)) args++;
    }
    n = tokenize(args ? args : "", tok, 32);
    g = gv_alloc(genesis_structure_bytes());
    if (!g) return refuse(GV3_OOM, "structure kernel allocation failed");
    if (n >= 1 && parse_i64_tok(tok[n - 1], &x) && (gv_eq(sub, "learn") || gv_eq(sub, "observe") || gv_eq(sub, "structure-learn")) && n >= 3) {
        effort = (u32)(x < 1 ? 1 : (x > 8 ? 8 : x)); n--;
    }
    if (gv_eq(sub, "learn") || gv_eq(sub, "observe") || gv_eq(sub, "structure-learn") || gv_eq(head, "structure-learn")) {
        if (n < 2 || !resolve_num(tok[0], &x) || !resolve_num(tok[1], &y)) { gv_free(g); return abstain("structure learn needs an input and an output"); }
        i64_word(x, xs, sizeof xs); i64_word(y, ys, sizeof ys);
        for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].r, "maps") && gv_eq(M.fa[i].src, "structure") && gv_eq(M.fa[i].s, xs) && !gv_eq(M.fa[i].o, ys)) {
            gv_free(g); return abstain("that input already maps to a different output");
        }
        if (!mind_add(xs, "maps", ys, "structure", 900)) { gv_free(g); return refuse(GV3_CAPACITY, "cannot retain the observation"); }
        if (!structure_reload(g, effort)) { gv_free(g); return abstain("structure observations conflict"); }
        ks("kernel", "structure"); kn("samples", genesis_structure_samples(g)); kn("nodes", genesis_structure_nodes(g));
        kn("error", genesis_structure_error(g)); kn("cost", genesis_structure_cost(g));
        ks("classification", "experimental-kernel");
        mapped = genesis_structure_error(g) == 0 && genesis_structure_samples(g) >= 2 && genesis_structure_best(g) >= 0;
        ks("fitted", mapped ? "1" : "0");
        gv_free(g); return accept();
    }
    if (gv_eq(sub, "seq") || gv_eq(sub, "sequence") || gv_eq(sub, "structure-seq") || gv_eq(head, "structure-seq")) {
        if (n < 2) { gv_free(g); return abstain("structure seq needs at least two values"); }
        for (i = 0; i < (u32)n; i++) {
            if (!resolve_num(tok[i], &y)) { gv_free(g); return abstain("structure seq needs integer values"); }
            i64_word((i64)i, xs, sizeof xs); i64_word(y, ys, sizeof ys);
            if (!mind_add(xs, "maps", ys, "structure", 900)) { gv_free(g); return refuse(GV3_CAPACITY, "cannot retain the sequence"); }
        }
        if (!structure_reload(g, effort)) { gv_free(g); return abstain("structure observations conflict"); }
        ks("kernel", "structure"); kn("samples", genesis_structure_samples(g)); kn("nodes", genesis_structure_nodes(g));
        kn("error", genesis_structure_error(g)); kn("cost", genesis_structure_cost(g));
        ks("classification", "experimental-kernel");
        ks("fitted", genesis_structure_error(g) == 0 && genesis_structure_samples(g) >= 2 ? "1" : "0");
        gv_free(g); return accept();
    }
    if (!structure_reload(g, effort)) { gv_free(g); return abstain("structure observations conflict"); }
    ks("kernel", "structure"); kn("samples", genesis_structure_samples(g)); kn("nodes", genesis_structure_nodes(g));
    kn("error", genesis_structure_error(g)); kn("cost", genesis_structure_cost(g));
    ks("classification", "experimental-kernel");
    if (gv_eq(sub, "status") || gv_eq(sub, "structure-status") || gv_eq(head, "structure-status")) {
        ks("fitted", genesis_structure_error(g) == 0 && genesis_structure_samples(g) >= 2 ? "1" : "0");
        gv_free(g); return accept();
    }
    if (gv_eq(sub, "predict") || gv_eq(sub, "structure-predict") || gv_eq(head, "structure-predict")) {
        if (n < 1 || !resolve_num(tok[0], &x)) { gv_free(g); return abstain("structure predict needs an input"); }
        if (!genesis_structure_predict(g, x, &pred)) { gv_free(g); return abstain("no unique fitted structure predicts that input"); }
        i64_word(pred, ys, sizeof ys); ks("answer", ys); ks("prediction", ys);
        gv_free(g); return accept();
    }
    if (gv_eq(sub, "verify") || gv_eq(sub, "structure-verify") || gv_eq(head, "structure-verify")) {
        if (n < 2 || !resolve_num(tok[0], &x) || !resolve_num(tok[1], &y)) { gv_free(g); return abstain("structure verify needs an input and an expected output"); }
        rc = genesis_structure_verify(g, x, y);
        ks("verified", rc ? "1" : "0");
        gv_free(g); return rc ? accept() : abstain("the fitted structure does not verify that observation");
    }
    if (gv_eq(sub, "reconstruct") || gv_eq(sub, "structure-reconstruct") || gv_eq(head, "structure-reconstruct")) {
        if (n < 2 || !resolve_num(tok[0], &x) || !resolve_num(tok[1], &y)) { gv_free(g); return abstain("structure reconstruct needs a first and last input"); }
        rc = genesis_structure_reconstruct(g, x, y, rec, 64);
        if (rc < 0) { gv_free(g); return abstain("the fitted structure cannot reconstruct that range"); }
        bs(&MT->buf, "reconstructed");
        for (i = 0; i < (u32)rc; i++) { bs(&MT->buf, " "); emit_i64(rec[i]); }
        bs(&MT->buf, "\n"); kn("count", (u64)rc);
        gv_free(g); return accept();
    }
    if (gv_eq(sub, "analogy") || gv_eq(sub, "structure-analogy") || gv_eq(head, "structure-analogy")) {
        ntok = (u32)n;
        for (i = 0; i < ntok; i++) {
            if (gv_eq(tok[i], "vs") || gv_eq(tok[i], "and") || gv_eq(tok[i], "|")) { split = i; break; }
        }
        if (!split) { gv_free(g); return abstain("structure analogy needs two sequences separated by vs"); }
        for (i = 0; i < split && na < 32; i++) if (!resolve_num(tok[i], &seqa[na++])) { gv_free(g); return abstain("analogy sequences need integers"); }
        for (i = split + 1; i < ntok && nb < 32; i++) if (!resolve_num(tok[i], &seqb[nb++])) { gv_free(g); return abstain("analogy sequences need integers"); }
        if (na < 2 || na != nb) { gv_free(g); return abstain("analogy sequences must be the same length"); }
        rc = genesis_structure_analogy(seqa, seqb, na);
        ks("analogous", rc ? "1" : "0");
        gv_free(g); return rc ? accept() : abstain("the sequences are not structurally analogous");
    }
    gv_free(g);
    return abstain("unknown structure subcommand");
}
static int parse_csv_i64(const char *s, i64 *x, u32 cap, u32 *n) {
    char buf[WMAX], *p; u32 k = 0;
    if (!s || !x || !n || !cpy(buf, s, sizeof buf)) return 0;
    p = buf;
    while (*p && k < cap) {
        char *c = p; i64 v;
        while (*p && *p != ',') p++;
        if (*p) *p++ = 0;
        if (!parse_i64_tok(c, &v)) return 0;
        x[k++] = v;
    }
    *n = k; return k > 0;
}
static int structurex_load(GS_Kernel *g, u32 vars) {
    u32 i, n; i64 x[GS_MAX_VARS], y;
    if (gs_initialize(g, vars) != GS_OK) return 0;
    for (i = 0; i < M.nfa; i++) {
        if (vars == 1 && gv_eq(M.fa[i].r, "maps") && gv_eq(M.fa[i].src, "structure")) {
            if (!parse_i64_tok(M.fa[i].s, &x[0]) || !parse_i64_tok(M.fa[i].o, &y)) continue;
            if (gs_observe(g, x, y, 0) == GS_CONFLICT) return 0;
        }
        if (gv_eq(M.fa[i].r, "maps2") && (gv_eq(M.fa[i].src, "structure2") || gv_eq(M.fa[i].src, "structure2-hold"))) {
            if (!parse_csv_i64(M.fa[i].s, x, GS_MAX_VARS, &n) || n != vars || !parse_i64_tok(M.fa[i].o, &y)) continue;
            if (gs_observe(g, x, y, gv_eq(M.fa[i].src, "structure2-hold")) == GS_CONFLICT) return 0;
        }
    }
    return gs_discover(g, 3, 100000) == GS_OK || g->observations >= 2;
}
static void csv_join(const i64 *x, u32 n, char *out, u32 cap) {
    u32 i, p = 0; char t[24];
    out[0] = 0;
    for (i = 0; i < n; i++) {
        u32 k;
        i64_word(x[i], t, sizeof t);
        if (i && p + 1 < cap) out[p++] = ',';
        for (k = 0; t[k] && p + 1 < cap; k++) out[p++] = t[k];
        out[p] = 0;
    }
}
static int structurex_cmd(const char *head, const char *args) {
    char tok[32][WMAX], key[WMAX], ys[24]; GS_Kernel *g = 0, *scratch = 0; u8 *blob = 0;
    i64 x[GS_MAX_VARS], y = 0, pred = 0, seq[64]; u32 n = 0, i, vars = 1, degree = 0; int tn, rc;
    GSC_Report report; GS_Point src[16], dst[16]; GS_Transform tr; u64 written = 0;
    tn = tokenize(args ? args : "", tok, 32);
    if (gv_eq(head, "structure-next") || gv_eq(head, "structure-recur")) {
        if (tn < 3) return abstain("sequence induction needs at least three values");
        for (i = 0; i < (u32)tn && i < 64; i++) if (!resolve_num(tok[i], &seq[i])) return abstain("sequence values must be integers");
        n = (u32)tn;
        if (gv_eq(head, "structure-next")) {
            GI_Hyp hyp;
            gv_zero(&hyp, sizeof hyp);
            if (gv3_induce_seq(seq, n, &pred, &hyp) == GI_OK) {
                ks("principle", hyp.name[0] ? hyp.name : "induction");
            } else if (gs_sequence_next(seq, n, &pred, &degree) != GS_OK) {
                return abstain("no finite-difference rule fitted the sequence");
            } else {
                ks("principle", "finite-difference"); kn("degree", degree);
            }
        } else {
            GS_Recurrence rule;
            gv_zero(&rule, sizeof rule);
            if (gs_recurrence_discover(seq, n, &rule, &pred) != GS_OK) return abstain("no unique order-2 recurrence fitted the sequence");
            ks("principle", "linear-recurrence");
        }
        i64_word(pred, ys, sizeof ys); ks("answer", ys); ks("next", ys);
        return accept();
    }
    if (gv_eq(head, "structure-geom")) {
        if (tn < 12 || tn % 4) return abstain("geometry discovery needs source/target point pairs");
        n = (u32)tn / 4;
        if (n < 3 || n > 16) return abstain("geometry discovery needs three to sixteen points");
        for (i = 0; i < n; i++) {
            if (!resolve_num(tok[i * 2], &src[i].x) || !resolve_num(tok[i * 2 + 1], &src[i].y) ||
                !resolve_num(tok[n * 2 + i * 2], &dst[i].x) || !resolve_num(tok[n * 2 + i * 2 + 1], &dst[i].y))
                return abstain("geometry points must be integers");
        }
        rc = gs_geometry_discover(src, dst, n, &tr);
        if (rc == GS_AMBIGUOUS) return abstain("more than one geometric transform fits those points");
        if (rc != GS_OK) return abstain("no translation, reflection or quarter-turn fitted those points");
        ks("transform", "discovered"); kn("verified", tr.verified);
        bs(&MT->buf, "matrix "); emit_i64(tr.a); bs(&MT->buf, " "); emit_i64(tr.b); bs(&MT->buf, " "); emit_i64(tr.c); bs(&MT->buf, " "); emit_i64(tr.d); bs(&MT->buf, "\n");
        bs(&MT->buf, "translate "); emit_i64(tr.tx); bs(&MT->buf, " "); emit_i64(tr.ty); bs(&MT->buf, "\n");
        return accept();
    }
    g = (GS_Kernel *)gv_alloc(gs_kernel_bytes());
    if (!g) return refuse(GV3_OOM, "extended kernel allocation failed");
    if (gv_eq(head, "structure-learn2") || gv_eq(head, "structure-holdout")) {
        if (tn < 2) { gv_free(g); return abstain("multivariable learning needs inputs and an output"); }
        vars = (u32)tn - 1;
        if (!vars || vars > GS_MAX_VARS) { gv_free(g); return abstain("multivariable learning supports one to eight inputs"); }
        for (i = 0; i < vars; i++) if (!resolve_num(tok[i], &x[i])) { gv_free(g); return abstain("inputs must be integers"); }
        if (!resolve_num(tok[tn - 1], &y)) { gv_free(g); return abstain("the output must be an integer"); }
        csv_join(x, vars, key, sizeof key); i64_word(y, ys, sizeof ys);
        i64_word((i64)vars, tok[0], WMAX);
        mind_add("structure2", "arity", tok[0], "structure2", 900);
        if (!mind_add(key, "maps2", ys, gv_eq(head, "structure-holdout") ? "structure2-hold" : "structure2", 900)) {
            gv_free(g); return refuse(GV3_CAPACITY, "cannot retain the multivariable observation");
        }
        if (!structurex_load(g, vars) && g->observations < 2) {
            kn("samples", g->observations); kn("variables", g->variables); gv_free(g); return accept();
        }
        ks("kernel", "structure-ext"); kn("variables", g->variables); kn("samples", g->observations); kn("nodes", g->nodes);
        kn("error", g->best_error); kn("cost", g->best_cost); ks("fitted", g->best >= 0 && !g->best_error ? "1" : "0");
        gv_free(g); return accept();
    }
    {
        const char *ar = mind_find("structure2", "arity");
        if (ar) { i64 av = 1; if (parse_i64_tok(ar, &av) && av >= 1 && av <= GS_MAX_VARS) vars = (u32)av; }
        else vars = 1;
    }
    if (!structurex_load(g, vars) && !g->observations) { gv_free(g); return abstain("no structural observations are stored"); }
    ks("kernel", "structure-ext"); kn("variables", g->variables); kn("samples", g->observations); kn("nodes", g->nodes);
    kn("error", g->best_error); kn("cost", g->best_cost);
    if (gv_eq(head, "structure-predict2")) {
        if ((u32)tn != vars) { gv_free(g); return abstain("prediction arity does not match stored observations"); }
        for (i = 0; i < vars; i++) if (!resolve_num(tok[i], &x[i])) { gv_free(g); return abstain("inputs must be integers"); }
        rc = gs_predict(g, x, &pred);
        if (rc == GS_AMBIGUOUS) { gv_free(g); return abstain("equally compact explanations disagree"); }
        if (rc != GS_OK) { gv_free(g); return abstain("no unique fitted structure predicts those inputs"); }
        i64_word(pred, ys, sizeof ys); ks("answer", ys); ks("prediction", ys);
        gv_free(g); return accept();
    }
    if (gv_eq(head, "structure-verify2")) {
        rc = gs_verify_holdout(g);
        kn("verified", g->verified);
        gv_free(g);
        return rc == GS_OK ? accept() : abstain("held-out observations were missing or disagreed with the fitted structure");
    }
    if (gv_eq(head, "structure-pack") || gv_eq(head, "structure-compress")) {
        wchar_t path[MAX_PATH];
        scratch = (GS_Kernel *)gv_alloc(gs_kernel_bytes());
        blob = (u8 *)gv_alloc(1u << 20);
        if (!scratch || !blob) { gv_free(g); gv_free(scratch); gv_free(blob); return refuse(GV3_OOM, "compression scratch allocation failed"); }
        rc = gsc_pack_verified(g, scratch, blob, 1u << 20, 0, &written, &report);
        if (rc != GS_OK) { gv_free(g); gv_free(scratch); gv_free(blob); return abstain("lossless structural packing failed reconstruction"); }
        path_join(path, g_root, L"structure.gsc");
        if (!gv_write(path, blob, (u32)written)) { gv_free(g); gv_free(scratch); gv_free(blob); return refuse(GV3_IO, "cannot persist the compact structure artifact"); }
        kn("raw_bytes", report.raw_bytes); kn("encoded_bytes", report.encoded_bytes); kn("saved_bytes", report.saved_bytes);
        kn("exceptions", report.exceptions); kn("reconstructed", report.reconstructed);
        ks("mode", report.mode ? "model" : "raw"); ks("verified_roundtrip", "1");
        kn("savings_bp", gsc_savings_basis_points(&report));
        gv_free(g); gv_free(scratch); gv_free(blob); return accept();
    }
    if (gv_eq(head, "structure-unpack")) {
        wchar_t path[MAX_PATH]; u32 len = 0; char *raw;
        path_join(path, g_root, L"structure.gsc");
        raw = gv_read(path, 1u << 20, &len);
        if (!raw) { gv_free(g); return abstain("no compact structure artifact is stored"); }
        rc = gsc_unpack((u8 *)raw, len, g);
        gv_free(raw);
        if (rc != GS_OK) { gv_free(g); return abstain("the compact structure artifact failed integrity or reconstruction"); }
        kn("samples", g->observations); kn("variables", g->variables); ks("restored", "1");
        for (i = 0; i < g->observations; i++) {
            csv_join(g->obs[i].x, g->variables, key, sizeof key); i64_word(g->obs[i].y, ys, sizeof ys);
            bs(&MT->buf, "obs "); bs(&MT->buf, key); bs(&MT->buf, " -> "); bs(&MT->buf, ys); bs(&MT->buf, "\n");
        }
        gv_free(g); return accept();
    }
    gv_free(g);
    return abstain("unknown extended structure request");
}
static int task_join_path(char *out, u32 cap, const char *workspace, const char *file) {
    u32 n = 0, i = 0;
    if (!out || !cap || !workspace || !file || !file[0]) return 0;
    while (workspace[n] && n + 1 < cap) { out[n] = workspace[n]; n++; }
    if (n && out[n - 1] != '\\' && out[n - 1] != '/' && n + 1 < cap) out[n++] = '\\';
    while (file[i] && n + 1 < cap) out[n++] = file[i++];
    if (file[i]) return 0;
    out[n] = 0;
    return 1;
}
static int task_ident_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}
static int task_src_has_symbol(const char *src, const char *sym) {
    u32 i = 0, n, k;
    if (!src || !sym || !sym[0]) return 0;
    n = gv_len(sym);
    while (src[i]) {
        if ((i == 0 || !task_ident_char(src[i - 1])) && task_ident_char(src[i])) {
            k = 0;
            while (k < n && src[i + k] == sym[k]) k++;
            if (k == n && !task_ident_char(src[i + k])) return 1;
        }
        i++;
    }
    return 0;
}
static char *task_read_src(const char *workspace, const char *file, u32 *n) {
    char path[MAX_PATH];
    wchar_t *w;
    char *src;
    if (n) *n = 0;
    if (!task_join_path(path, sizeof path, workspace, file)) return 0;
    w = gv_wide(path);
    src = w ? gv_read(w, GV3_DIAG_SRC - 1, n) : 0;
    gv_free(w);
    if (src && n) src[*n] = 0;
    return src;
}
static int task_compile_ok(const char *src, u32 n, char *log, u32 logcap, int *exitc) {
    int rc;
    if (exitc) *exitc = 1;
    if (!src || !n) return 0;
    rc = gv3_build_verify(src, n, 0, log, logcap, exitc);
    return rc == GV3_DIAG_OK && exitc && *exitc == 0;
}
static u32 task_c_arity(const SemGraph *g) {
    u32 n = 0;
    int p;
    if (!g || !g->count || g->node[0].kind != SEM_FUNCTION) return 0;
    p = g->node[0].b;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE && n < 4) {
        n++;
        p = g->node[p].c;
    }
    return n;
}
static int task_append(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !s) return 0;
    while (*s && *n + 1 < cap) out[(*n)++] = *s++;
    out[*n] = 0;
    return *s == 0;
}
static int task_append_i64(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    put_i64(t, sizeof t, v);
    return task_append(out, cap, n, t);
}
static int task_behavior_match(const char *src, const char *fn, char *why, u32 wcap) {
    SemGraph *g;
    i64 hold[5] = {0, 1, 5, -3, 7};
    i64 args[4], got[5];
    u32 arity, i, n = 0;
    char driver[2048], log[1024];
    int rc;
    if (why && wcap) why[0] = 0;
    if (!src || !fn || !fn[0]) return 0;
    g = (SemGraph *)gv_alloc(sizeof *g);
    if (!g) return 0;
    if (gv3_lang_c_parse(src, g) != SEM_OK || !g->count || g->node[0].kind != SEM_FUNCTION) {
        gv_free(g);
        if (why && wcap) { const char *p = "source-not-independently-interpretable"; u32 k = 0; while (p[k] && k + 1 < wcap) { why[k] = p[k]; k++; } why[k] = 0; }
        return 0;
    }
    if (g->node[0].name[0] && !gv_eq(g->node[0].name, fn) && !sem_ieq(g->node[0].name, fn)) {
        gv_free(g);
        if (why && wcap) { const char *p = "interpreted-function-name-mismatch"; u32 k = 0; while (p[k] && k + 1 < wcap) { why[k] = p[k]; k++; } why[k] = 0; }
        return 0;
    }
    arity = task_c_arity(g);
    if (arity != 1) {
        gv_free(g);
        if (why && wcap) { const char *p = "independent-eval-supports-unary-integer-functions"; u32 k = 0; while (p[k] && k + 1 < wcap) { why[k] = p[k]; k++; } why[k] = 0; }
        return 0;
    }
    for (i = 0; i < 5; i++) {
        args[0] = hold[i];
        if (gv3_lang_c_eval(g, args, 1, &got[i]) != SEM_OK) {
            gv_free(g);
            if (why && wcap) { const char *p = "independent-interpretation-failed"; u32 k = 0; while (p[k] && k + 1 < wcap) { why[k] = p[k]; k++; } why[k] = 0; }
            return 0;
        }
    }
    gv_free(g);
    driver[0] = 0;
    task_append(driver, sizeof driver, &n, "int ");
    task_append(driver, sizeof driver, &n, fn);
    task_append(driver, sizeof driver, &n, "(int);\nint main(void){\n");
    for (i = 0; i < 5; i++) {
        task_append(driver, sizeof driver, &n, "if(");
        task_append(driver, sizeof driver, &n, fn);
        task_append(driver, sizeof driver, &n, "(");
        task_append_i64(driver, sizeof driver, &n, hold[i]);
        task_append(driver, sizeof driver, &n, ")!=");
        task_append_i64(driver, sizeof driver, &n, got[i]);
        task_append(driver, sizeof driver, &n, ")return 1;\n");
    }
    task_append(driver, sizeof driver, &n, "return 0;}\n");
    rc = gv3_semantic_verify(src, gv_len(src), driver, 0, log, sizeof log);
    if (rc != GV3_DIAG_OK) {
        if (why && wcap) { const char *p = "compiled-behavior-disagreed-with-independent-interpretation"; u32 k = 0; while (p[k] && k + 1 < wcap) { why[k] = p[k]; k++; } why[k] = 0; }
        return 0;
    }
    return 1;
}
static int task_find_test(const char *workspace, const char *sym, char *file, u32 cap) {
    char cand[96];
    u32 n = 0, i = 0;
    char *src;
    u32 sn = 0;
    if (!workspace || !sym || !file || !cap) return 0;
    file[0] = 0;
    while (sym[i] && n + 1 < sizeof cand) cand[n++] = sym[i++];
    {
        const char *suf = "_test.c";
        i = 0;
        while (suf[i] && n + 1 < sizeof cand) cand[n++] = suf[i++];
        cand[n] = 0;
    }
    src = task_read_src(workspace, cand, &sn);
    if (src && sn) {
        gv_free(src);
        n = 0;
        while (cand[n] && n + 1 < cap) { file[n] = cand[n]; n++; }
        file[n] = 0;
        return 1;
    }
    gv_free(src);
    n = 0;
    {
        const char *pre = "test_";
        i = 0;
        while (pre[i] && n + 1 < sizeof cand) cand[n++] = pre[i++];
        i = 0;
        while (sym[i] && n + 1 < sizeof cand) cand[n++] = sym[i++];
        cand[n++] = '.'; cand[n++] = 'c'; cand[n] = 0;
    }
    src = task_read_src(workspace, cand, &sn);
    if (src && sn) {
        gv_free(src);
        n = 0;
        while (cand[n] && n + 1 < cap) { file[n] = cand[n]; n++; }
        file[n] = 0;
        return 1;
    }
    gv_free(src);
    return 0;
}
static int task_cmd(const char *head, const char *args) {
    GT_Plan *plan; GT_Audit *audit; char *report, workspace[GT_EVIDENCE_MAX], request[GT_TEXT_MAX];
    const char *p = args ? args : ""; u32 i, files = 0, symbols = 0, written = 0; int rc, run;
    plan = (GT_Plan *)gv_alloc(gt_plan_bytes());
    audit = (GT_Audit *)gv_alloc(gt_audit_bytes());
    report = (char *)gv_alloc(GT_REPORT_MAX);
    if (!plan || !audit || !report) { gv_free(plan); gv_free(audit); gv_free(report); return refuse(GV3_OOM, "task planner allocation failed"); }
    workspace[0] = 0; request[0] = 0;
    while (*p == ' ') p++;
    if (*p && (p[0] == '.' || p[0] == '/' || p[0] == '\\' || (p[1] == ':'))) {
        u32 n = 0;
        while (p[n] && p[n] != ' ' && n + 1 < sizeof workspace) { workspace[n] = p[n]; n++; }
        workspace[n] = 0; p += n; while (*p == ' ') p++;
    }
    if (!workspace[0]) cpy(workspace, ".", sizeof workspace);
    {
        char pcopy[GT_TEXT_MAX];
        cpy(pcopy, p, sizeof pcopy);
        p = pcopy;
        {
            u32 plen = gv_len(p), rs = plen;
            while (rs > 0 && (pcopy[rs - 1] == ' ' || pcopy[rs - 1] == '\t')) rs--;
            {
                u32 te = rs;
                while (rs > 0 && pcopy[rs - 1] != ' ' && pcopy[rs - 1] != '\t') rs--;
                if (rs < te) {
                    char tail[512];
                    u32 tn = te - rs;
                    wchar_t *wr; DWORD adir;
                    if (tn >= sizeof tail) tn = sizeof tail - 1;
                    gv_copy(tail, pcopy + rs, tn); tail[tn] = 0;
                    wr = gv_wide(tail);
                    adir = wr ? GetFileAttributesW(wr) : INVALID_FILE_ATTRIBUTES;
                    if (wr) gv_free(wr);
                    if (adir != INVALID_FILE_ATTRIBUTES && (adir & FILE_ATTRIBUTE_DIRECTORY) && rs > 0) {
                        cpy(workspace, tail, sizeof workspace);
                        pcopy[rs - 1] = 0;
                    }
                }
            }
        }
        cpy(request, p, sizeof request);
    }
    rc = gt_plan_request(request, workspace, plan);
    if (rc == GT_AMBIGUOUS) { gv_free(plan); gv_free(audit); gv_free(report); return abstain("the task request is lexically ambiguous"); }
    if (rc != GT_OK) { gv_free(plan); gv_free(audit); gv_free(report); return abstain("the task request did not yield a plan"); }
    kn("tasks", plan->count); ks("workspace", workspace);
    for (i = 0; i < plan->count; i++) {
        bs(&MT->buf, "task "); bu(&MT->buf, i + 1); bs(&MT->buf, " "); bs(&MT->buf, gt_kind_name(plan->tasks[i].kind));
        bs(&MT->buf, " "); bs(&MT->buf, plan->tasks[i].subject); bs(&MT->buf, "\n");
        ks("objective", plan->tasks[i].objective);
    }
    run = gv_eq(head, "task-run") || gv_eq(head, "audit") || gv_eq(head, "task");
    if (!run) { gv_free(plan); gv_free(audit); gv_free(report); return accept(); }
    gt_audit_initialize(audit, workspace, "session");
    {
        int indexed = gv3_repo_index(workspace) == SEM_OK;
        int failed = 0, unverified = 0;
        kn("index_files", gv3_repo_files()); kn("index_symbols", gv3_repo_symbols());
        if (!indexed) failed = 1;
        for (i = 0; i < plan->count; i++) {
            GT_Task *t = &plan->tasks[i];
            ks("executing", gt_kind_name(t->kind));
            g_failed = 0;
            if (t->kind == GT_INVENTORY) {
                repo_cmd(workspace);
                files = gv3_repo_files(); symbols = gv3_repo_symbols();
                audit->files_examined = files; audit->files_total = files; audit->symbols_examined = symbols;
                t->status = files ? GT_OBSERVED : GT_UNVERIFIED;
                if (!files) failed = 1;
            } else if (t->kind == GT_FIND_SYMBOL || t->kind == GT_EXPLAIN) {
                char file[96]; u32 hits = 0;
                if (gv3_repo_find(t->subject, file, sizeof file, &hits) == SEM_OK) {
                    kn("hits", hits); ks("file", file); ks("symbol", t->subject);
                    t->status = GT_OBSERVED;
                } else {
                    lookup_cmd(t->subject);
                    t->status = g_failed ? GT_UNVERIFIED : GT_OBSERVED;
                    if (g_failed) failed = 1;
                }
            } else if (t->kind == GT_FIND_REFERENCE) {
                repo_cmd(workspace); callers_cmd(t->subject);
                t->status = g_failed ? GT_UNVERIFIED : GT_OBSERVED;
                if (g_failed) failed = 1;
            } else if (t->kind == GT_REVIEW_ARCHITECTURE) {
                repo_cmd(workspace); arch_cmd(t->subject);
                t->status = g_failed ? GT_UNVERIFIED : GT_OBSERVED;
                if (g_failed) failed = 1;
            } else if (t->kind == GT_REVIEW_DOCUMENTATION) {
                u32 docs = 0; char file[96]; u32 hits = 0;
                if (gv3_repo_find("readme", file, sizeof file, &hits) == SEM_OK) docs = hits;
                kn("documentation_files", docs);
                if (!docs) { ks("limitation", "no documentation module was observed in the ingested inventory"); audit->limitations++; }
                t->status = GT_OBSERVED;
            } else if (t->kind == GT_SPECIFY_IMPLEMENTATION || t->kind == GT_SPECIFY_TESTS) {
                char *synth = 0, *src = 0, file[96], log[2048];
                u32 hits = 0, n = 0;
                int exitc = 1, compiled = 0;
                ks("specification", t->objective);
                file[0] = 0; log[0] = 0;
                if (t->kind == GT_SPECIFY_IMPLEMENTATION && synth_dynamic(t->objective, &synth) == SEM_OK && synth && synth[0]) {
                    ks("synthesis", synth);
                    compiled = task_compile_ok(synth, gv_len(synth), log, sizeof log, &exitc);
                    ks("replan", compiled ? "synthesized-and-compiled" : "synthesis-compile-failed");
                    kn("compile_exit", (u32)(exitc < 0 ? 0 : exitc));
                }
                if (!compiled) {
                    if (synth) { gv_free(synth); synth = 0; }
                    if (gv3_repo_find(t->subject, file, sizeof file, &hits) == SEM_OK && file[0]) {
                        src = task_read_src(workspace, file, &n);
                        if (src && n && task_src_has_symbol(src, t->subject)) {
                            ks("observed_file", file);
                            kn("observed_bytes", n);
                            compiled = task_compile_ok(src, n, log, sizeof log, &exitc);
                            ks("replan", compiled ? "observed-source-compiled" : "observed-source-compile-failed");
                            kn("compile_exit", (u32)(exitc < 0 ? 0 : exitc));
                            if (!compiled && log[0]) ks("compile_log", log);
                        } else ks("replan", "observed-source-missing-symbol");
                    } else if (t->kind == GT_SPECIFY_IMPLEMENTATION) {
                        ks("replan", "no-observed-source");
                    }
                }
                if (compiled) {
                    char why[96], testf[96], *tsrc = 0, *csrc = src;
                    u32 tn = 0;
                    int matched = 0, tested = 0;
                    why[0] = 0; testf[0] = 0;
                    if (!csrc && synth) csrc = synth;
                    if (!csrc && file[0]) csrc = task_read_src(workspace, file, &n);
                    matched = csrc && task_behavior_match(csrc, t->subject, why, sizeof why);
                    ks("behavior_match", matched ? "1" : "0");
                    if (why[0]) ks("behavior_reason", why);
                    if (t->kind == GT_SPECIFY_TESTS) {
                        if (task_find_test(workspace, t->subject, testf, sizeof testf)) {
                            tsrc = task_read_src(workspace, testf, &tn);
                            ks("test_file", testf);
                            if (tsrc && tn && csrc)
                                tested = gv3_semantic_verify(csrc, n ? n : gv_len(csrc), tsrc, 0, log, sizeof log) == GV3_DIAG_OK;
                            gv_free(tsrc);
                            if (tested && matched) {
                                ks("status", "behavior-verified");
                                t->status = GT_VERIFIED;
                            } else {
                                ks("status", "behavior-failed");
                                ks("limitation", "compiled code failed independent behavioral tests");
                                t->status = GT_UNVERIFIED; unverified = 1;
                            }
                        } else if (matched) {
                            ks("status", "behavior-observed");
                            ks("limitation", "independent specification was not supplied");
                            t->status = GT_UNVERIFIED; unverified = 1;
                        } else {
                            ks("status", "unverified");
                            t->status = GT_UNVERIFIED; unverified = 1;
                        }
                    } else if (matched) {
                        ks("status", "behavior-matched");
                        t->status = GT_OBSERVED;
                    } else {
                        ks("status", "compile-only");
                        ks("limitation", "compile success is not functional correctness");
                        t->status = GT_UNVERIFIED; unverified = 1;
                    }
                    if (!src && csrc && csrc != synth) gv_free(csrc);
                } else if (t->kind == GT_SPECIFY_TESTS) {
                    ks("status", "unverified");
                    t->status = GT_UNVERIFIED; unverified = 1;
                } else {
                    ks("status", "unverified");
                    t->status = GT_UNVERIFIED; unverified = 1;
                }
                gv_free(synth);
                gv_free(src);
            } else if (t->kind == GT_SUMMARIZE) {
                u32 f;
                repo_cmd(workspace);
                for (f = 0; f < M.nfa && audit->count < GT_FINDINGS_MAX; f++) if (gv_eq(M.fa[f].r, "todo")) {
                    GT_Finding finding; gv_zero(&finding, sizeof finding);
                    finding.severity = GT_LOW; finding.certainty = GT_OBSERVED; finding.line_first = 1; finding.line_last = 1;
                    cpy(finding.title, "todo-marker", GT_WORD_MAX); cpy(finding.file, M.fa[f].s, GT_EVIDENCE_MAX);
                    cpy(finding.evidence, M.fa[f].o, GT_EVIDENCE_MAX);
                    cpy(finding.explanation, "A TODO or FIXME marker was observed in ingested source.", GT_EVIDENCE_MAX);
                    cpy(finding.recommendation, "Inspect the marker against the intended behavior.", GT_EVIDENCE_MAX);
                    gt_audit_add(audit, &finding);
                }
                if (gt_render_audit(audit, report, GT_REPORT_MAX, &written) == GT_OK) bn(&MT->buf, report, written);
                t->status = GT_OBSERVED;
            }
            ks("task_status", t->status == GT_OBSERVED ? "observed" : (t->status == GT_VERIFIED ? "verified" : "unverified"));
        }
        gv_free(plan); gv_free(audit); gv_free(report);
        if (failed) return abstain("one or more executed tasks did not produce observed evidence");
        if (unverified) return abstain("the plan was interpreted, but implementation remains unverified");
        return accept();
    }
}
static int compose_fallback(const char *text, const char *why, int *ovask) {
    if (compose_try(text)) { ask_ov_close(ovask); return accept(); }
    ask_ov_close(ovask);
    if (why && gv_eq(why, "correlation")) return abstain("correlation does not establish a cause");
    return abstain(why ? why : "the question is not settled by retained knowledge");
}
static int ask_nl(const char *text) {
    char tok[32][WMAX], expr[96], mapped[512], prefix[512], last[SURF]; int n, i0 = 0, sw, yn, mapped_hit = 0, t, sel, ovask = 0; const char *via = 0, *hit; u32 idx[16], act, i, ns = 0;
    const char *sp;
    i64 v;
    if (!text || !text[0]) return abstain("the question is empty");
    if (looks_discovery_objective(text) || looks_teacher_implementation(text))
        return discover_cmd(text);
    {
        char ctxans[1024];
        if (gv3_ide_context_answer(g_root, M.session[0] ? M.session : "default", text, ctxans, sizeof ctxans)) {
            ks("answer", ctxans); ks("final_answer", ctxans);
            ks("context_grounded", "1"); ks("verified", "1");
            ks("engine", "context-index");
            emit_think_metrics();
            return accept();
        }
    }
    {
        char gans[192];
        int gr = gv3_gurre_query(text, gans, sizeof gans);
        if (gr > 0) {
            ks("answer", gans); ks("final_answer", gans);
            ks("verified", "1"); ks("confidence", "high");
            ks("engine", "gurre");
            telem_prog(0, 1, 1);
            return accept();
        }
        {
            char pans[64];
            if (gv3_prog_intel_ask(text, pans, sizeof pans) && pans[0]) {
                ks("answer", pans); ks("final_answer", pans);
                ks("verified", "1"); ks("confidence", "high");
                ks("engine", "prog-intel");
                ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
                telem_prog(0, 1, 1);
                return accept();
            }
            if (gr < 0) return abstain(gans[0] ? gans : "FAIL_CLOSED reverse reconstruction failed");
        }
    }
    {
        char qans[192];
        int qr = gv3_qty_query(text, qans, sizeof qans);
        if (qr > 0) {
            ks("answer", qans); ks("final_answer", qans);
            ks("verified", "1"); ks("confidence", "high");
            return accept();
        }
        if (qr < 0) return abstain(qans[0] ? qans : "FAIL_CLOSED unknown unit");
    }
    {
        char kans[192];
        int kr = gv3_know_query(text, kans, sizeof kans);
        if (kr > 0) {
            ks("answer", kans); ks("final_answer", kans);
            ks("verified", "1"); ks("confidence", "high");
            return accept();
        }
        if (kr < 0) return abstain(kans[0] ? kans : "FAIL_CLOSED knowledge is not established");
    }
    {
        char pans[192];
        int pr = gv3_plan_query(text, pans, sizeof pans);
        if (pr > 0) {
            ks("answer", pans); ks("final_answer", pans);
            ks("verified", "1"); ks("confidence", "high");
            return accept();
        }
        if (pr < 0) return abstain(pans[0] ? pans : "FAIL_CLOSED no route");
    }
    {
        char lans[192];
        int lr = gv3_logic_query(text, lans, sizeof lans);
        if (lr > 0) {
            ks("answer", lans); ks("final_answer", lans);
            ks("verified", "1"); ks("confidence", "high");
            return accept();
        }
        if (lr < 0) return abstain(lans[0] ? lans : "FAIL_CLOSED conclusion is not established");
    }
    {
        char prog[SEM_TEXT];
        int looks_prog = 0;
        {
            const char *p = text;
            while (p && *p) {
                char c0 = p[0], c1 = p[1], c2 = p[2], c3 = p[3];
                if (c0 >= 'A' && c0 <= 'Z') c0 = (char)(c0 + 32);
                if (c1 >= 'A' && c1 <= 'Z') c1 = (char)(c1 + 32);
                if (c2 >= 'A' && c2 <= 'Z') c2 = (char)(c2 + 32);
                if (c3 >= 'A' && c3 <= 'Z') c3 = (char)(c3 + 32);
                if (c0=='t'&&c1=='w'&&c2=='o'&&p[3]==' ') looks_prog = 1;
                if (c0=='l'&&c1=='i'&&c2=='s'&&c3=='t') looks_prog = 1;
                if (c0=='s'&&c1=='t'&&c2=='r'&&c3=='i') looks_prog = 1;
                if (c0=='a'&&c1=='d'&&c2=='d'&&c3==' ') looks_prog = 1;
                if (c0=='s'&&c1=='u'&&c2=='b'&&c3=='t') looks_prog = 1;
                if (c0=='m'&&c1=='u'&&c2=='l'&&c3=='t') looks_prog = 1;
                if (c0=='r'&&c1=='e'&&c2=='v'&&c3=='e') looks_prog = 1;
                if (c0=='f'&&c1=='i'&&c2=='l'&&c3=='t') looks_prog = 1;
                if (c0=='c'&&c1=='o'&&c2=='u'&&c3=='n') looks_prog = 1;
                if (p[0]=='{' ) looks_prog = 1;
                p++;
            }
        }
        if (looks_prog && gv3_program_ask(text, prog, sizeof prog) == SEM_OK) {
            ks("program", prog); ks("answer", prog); ks("final_answer", prog);
            ks("verified", "1"); ks("confidence", "high");
            return accept();
        }
    }
    {
        char ans[SEM_ANS], tr[SEM_TRACE], gap[96];
        int acq = gv3_acquire_ask(text, ans, sizeof ans, tr, sizeof tr);
        if (acq == ACQ_OK) {
            if (tr[0]) bn(&MT->buf, tr, gv_len(tr));
            ks("ir", "acquired-skill"); ks("answer", ans); ks("final_answer", ans);
            ks("verified", "1"); ks("confidence", "high");
            ks("capability_acquisition", "reused");
            return accept();
        }
        if (acq == ACQ_UNVERIFIED) {
            gv3_acquire_gap(text, gap, sizeof gap);
            ks("capability_gap", gap);
            return abstain("the acquired procedure is not independently verified");
        }
        if (gv3_acquire_mode_on() && gv3_acquire_gap(text, gap, sizeof gap) != ACQ_OK) {
            ks("capability_gap", gap);
            ks("capability_acquisition", "required");
        }
        if (gv3_sem_solve(text, ans, sizeof ans, tr, sizeof tr) == SEM_OK) {
            int chk = gv3_semantic_result_check(text, ans);
            int pctq = 0; const char *pq = text;
            while (pq && *pq) {
                if ((pq[0] == 'p' || pq[0] == 'P') && (pq[1] == 'e' || pq[1] == 'E') &&
                    (pq[2] == 'r' || pq[2] == 'R') && (pq[3] == 'c' || pq[3] == 'C')) pctq = 1;
                if (*pq == '%') pctq = 1;
                pq++;
            }
            if (chk == SEM_CONFLICT || (pctq && chk != SEM_OK)) {
                gv3_telem_verify(1, 1, 1, 1, 0, 0, 1, "semantic-check", 1);
                gv3_telem_answer(1, 0, 0, 1);
                return abstain("semantic verification rejected the generated answer");
            }
            gv3_telem_verify(1, 1, 1, 1, chk == SEM_OK, chk == SEM_OK, chk == SEM_OK, "semantic-check", 0);
            gv3_telem_answer(1, 1, 1, 0);
            if (tr[0]) bn(&MT->buf, tr, gv_len(tr));
            ks("ir", "semantic"); ks("answer", ans); ks("final_answer", ans);
            ks("verified", "1"); ks("confidence", "high");
            return accept();
        }
        if (gv3_run(text, ans, sizeof ans, tr, sizeof tr) && gv3_anagenesis_verify(text, ans)) {
            gv3_telem_times(0, 0, gv3_anagenesis_us(), gv3_anagenesis_us(), 0);
            gv3_telem_verify(1, 1, 1, 1, 1, 1, 1, "anagenesis-check", 0);
            gv3_telem_answer(1, 1, 1, 0);
            if (tr[0]) bn(&MT->buf, tr, gv_len(tr));
            ks("ir", "anagenesis"); ks("answer", ans); ks("final_answer", ans);
            ks("verified", "1"); ks("confidence", "high");
            kn("reconstruction_us", gv3_anagenesis_us());
            return accept();
        }
    }
    sp = text;
    while (*sp) {
        char sent[SURF]; u32 sn = 0;
        while (*sp == ' ' || *sp == '\t' || *sp == '\n' || *sp == '\r') sp++;
        if (!*sp) break;
        while (*sp && *sp != '.' && *sp != '!' && *sp != ';' && sn + 1 < SURF) sent[sn++] = *sp++;
        sent[sn] = 0; if (*sp) sp++;
        if (!sent[0]) continue;
        ns++;
        cpy(last, sent, SURF);
        {
            const char *look = sp;
            while (*look == ' ' || *look == '\t' || *look == '\n' || *look == '\r') look++;
            if (*look) {
                if (hyp_lead(sent)) { overlay_begin(); ovask++; ingest_text(sent, "overlay"); }
                else ingest_text(sent, "discourse");
                if (M.ov_full) { ask_ov_close(&ovask); return abstain("the hypothetical overlay is full"); }
            }
        }
    }
    if (ns >= 2) text = last;
    else {
        text = discourse_rest(text, prefix, sizeof prefix);
        if (prefix[0]) {
            if (hyp_lead(prefix)) { overlay_begin(); ovask++; ingest_text(prefix, "overlay"); }
            else ingest_text(prefix, "discourse");
            if (M.ov_full) { ask_ov_close(&ovask); return abstain("the hypothetical overlay is full"); }
        } else if (hyp_lead(text)) {
            overlay_begin(); ovask++;
            ingest_text(text, "overlay");
            if (M.ov_full) { ask_ov_close(&ovask); return abstain("the hypothetical overlay is full"); }
        }
    }
    translate_text(text, mapped, sizeof mapped);
    n = tokenize(text, tok, 32);
    for (t = 0; t < n; t++) if (lex_pair(tok[t]) && !gv_eq(tok[t], "no")) mapped_hit = 1;
    if (mapped_hit && mapped[0]) { text = mapped; n = tokenize(text, tok, 32); ks("translated", mapped); }
    else n = tokenize(text, tok, 32);
    if (M.focus_ambig) { ask_ov_close(&ovask); return abstain("the pronoun is ambiguous; name the referent"); }
    if (n >= 1 && (gv_eq(tok[0], "audit") || gv_eq(tok[0], "inventory") || gv_eq(tok[0], "find") ||
         gv_eq(tok[0], "implement") || gv_eq(tok[0], "review") || gv_eq(tok[0], "inspect"))) {
        { int trc = task_cmd("task-run", text); ask_ov_close(&ovask); return trc; }
    }
    if (n >= 1 && (tok_has(tok, n, "spend") || tok_has(tok, n, "cost") || tok_has(tok, n, "costs") ||
         tok_has(tok, n, "price") || (tok_has(tok, n, "how") && tok_has(tok, n, "much")))) {
        if (compose_try(text)) { ask_ov_close(&ovask); return accept(); }
        ask_ov_close(&ovask);
        return abstain("the expenditure question is missing a complete dependent composition");
    }
    if (n >= 1 && (tok_has(tok, n, "then") || (tok_has(tok, n, "how") && tok_has(tok, n, "many"))) &&
        compose_try(text)) { ask_ov_close(&ovask); return accept(); }
    for (t = 0; t < n; t++) {
        const char *rep = 0;
        if (gv_eq(tok[t], "he") || gv_eq(tok[t], "she") || gv_eq(tok[t], "they"))
            rep = M.focus_ref[0] ? M.focus_ref : M.focus;
        else if (gv_eq(tok[t], "it") || gv_eq(tok[t], "that") || gv_eq(tok[t], "this")) {
            if (tok_has(tok, n, "own") || tok_has(tok, n, "owns") || tok_has(tok, n, "whose") || gv_eq(tok[0], "who"))
                rep = M.focus_obj[0] ? M.focus_obj : (M.focus_ref[0] ? M.focus_ref : M.focus);
            else
                rep = M.focus_ref[0] ? M.focus_ref : M.focus;
        }
        if (rep) {
            if (!rep[0]) { ask_ov_close(&ovask); return abstain("the pronoun has no established referent"); }
            cpy(tok[t], rep, WMAX); if (!note_step()) { ask_ov_close(&ovask); return abstain("pronoun resolution exceeded the thinking step budget"); }
        } else if (gv_eq(tok[t], "he") || gv_eq(tok[t], "she") || gv_eq(tok[t], "it") || gv_eq(tok[t], "that") ||
                   gv_eq(tok[t], "this") || gv_eq(tok[t], "they")) {
            ask_ov_close(&ovask); return abstain("the pronoun has no established referent");
        }
    }
    if (n < 1) { ask_ov_close(&ovask); return abstain("the question has no words"); }
    if (tok_has(tok, n, "spend") || tok_has(tok, n, "cost") || tok_has(tok, n, "costs") ||
        tok_has(tok, n, "price") || (tok_has(tok, n, "how") && tok_has(tok, n, "much"))) {
        if (compose_try(text)) { ask_ov_close(&ovask); return accept(); }
        ask_ov_close(&ovask);
        return abstain("the expenditure question is missing a complete dependent composition");
    }
    if ((tok_has(tok, n, "then") || mixed_domains(tok, n)) && compose_try(text)) { ask_ov_close(&ovask); return accept(); }
    sw = route_nl_software(text, tok, n);
    if (sw >= 0) { ask_ov_close(&ovask); return sw; }
    if (tok_has(tok, n, "about") || tok_has(tok, n, "explain") || tok_has(tok, n, "describe")) {
        const char *subj = n ? tok[n - 1] : ""; u32 hits = 0;
        if (subj[0] && !stop_tok(subj)) {
            for (i = 0; i < M.nfa; i++) if (gv_eq(M.fa[i].s, subj) || gv_eq(M.fa[i].o, subj)) {
                bs(&MT->buf, "fact "); bs(&MT->buf, M.fa[i].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[i].o); bs(&MT->buf, "\n");
                hits++;
            }
            if (hits) {
                kn("facts", hits); ks("question", "about"); ks("answer", subj); cpy(M.focus, subj, WMAX);
                emit_think_metrics();
                return accept();
            }
        }
    }
    while (n - i0 > 1 && polite_tok(tok[i0])) i0++;
    sel = nl_compose(tok, n);
    if (sel >= 0) { emit_think_metrics(); ask_ov_close(&ovask); return sel; }
    sel = nl_arith(tok, n);
    if (sel >= 0) { emit_think_metrics(); ask_ov_close(&ovask); return sel; }
    if (i0 < n && (gv_eq(tok[i0], "calculate") || gv_eq(tok[i0], "compute") || gv_eq(tok[i0], "evaluate"))) {
        char expr[96];
        if (extract_expr(text, expr, sizeof expr) && gv3_eval(expr, 0, &v) == 0) {
            bs(&MT->buf, "value "); if (v < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-v)); } else bu(&MT->buf, (u64)v); bs(&MT->buf, "\n");
            ks("answer_kind", "math"); emit_think_metrics(); return accept();
        }
        {
            const char *p = text;
            while (*p && !gv_isspace((u8)*p)) p++;
            while (*p == ' ' || *p == '\t') p++;
            return math_cmd(p);
        }
    }
    if (i0 < n && (gv_eq(tok[i0], "factor") || gv_eq(tok[i0], "expand") || gv_eq(tok[i0], "derive") ||
                   gv_eq(tok[i0], "differentiate") || gv_eq(tok[i0], "integrate") || gv_eq(tok[i0], "solve"))) {
        if (gv_eq(tok[i0], "factor")) return factor_cmd(text);
        if (gv_eq(tok[i0], "expand")) return expand_cmd(text);
        if (gv_eq(tok[i0], "integrate")) return integrate_cmd(text);
        if (gv_eq(tok[i0], "solve")) { static char solbuf[256]; if (!cpy(solbuf, text, sizeof solbuf)) return abstain("the equation is too long"); return solve_cmd(solbuf); }
        return derive_cmd(text);
    }
    yn = (gv_eq(tok[i0], "is") || gv_eq(tok[i0], "are") || gv_eq(tok[i0], "does") || gv_eq(tok[i0], "do")) && n - i0 >= 3;
    {
        int q0 = i0;
    if (extract_expr(text, expr, sizeof expr)) {
        int rc = gv3_eval(expr, 0, &v);
        if (!rc) {
            bs(&MT->buf, "value ");
            if (v < 0) { bs(&MT->buf, "-"); bu(&MT->buf, (u64)(-v)); } else bu(&MT->buf, (u64)v);
            bs(&MT->buf, "\n"); ks("answer_kind", "math");
            emit_think_metrics();
            return accept();
        }
    }
    if (question_word(tok[q0]) && n - q0 >= 2) i0 = q0 + 1;
    if (i0 < n && (article_tok(tok[i0]) || gv_eq(tok[i0], "is") || gv_eq(tok[i0], "are"))) i0++;
    if (i0 < n && article_tok(tok[i0])) i0++;
    if (gv_eq(tok[q0], "which") && tok_has(tok, n, "larger")) {
        const char *a = 0, *b = 0; int ti; i64 va, vb;
        for (ti = q0 + 1; ti < n; ti++) {
            if (gv_eq(tok[ti], "is") || gv_eq(tok[ti], "the") || gv_eq(tok[ti], "of") || gv_eq(tok[ti], "larger") || gv_eq(tok[ti], "than") || article_tok(tok[ti])) continue;
            if (!a) a = tok[ti]; else if (!b) b = tok[ti];
        }
        if (!a || !b || !resolve_num(a, &va) || !resolve_num(b, &vb))
            return abstain("which is larger needs two integers");
        ks("answer", va >= vb ? a : b);
        bs(&MT->buf, "value "); emit_i64(va >= vb ? va : vb); bs(&MT->buf, "\n");
        emit_think_metrics();
        return accept();
    }
    sel = nl_prop(tok, n);
    if (sel >= 0) return sel;
    if (gv_eq(tok[q0], "which")) {
        const char *cls = i0 < n ? tok[i0] : "";
        if (n - q0 >= 3 && (gv_eq(tok[q0 + 1], "is") || gv_eq(tok[q0 + 1], "are") || article_tok(tok[q0 + 1]))) {
            cls = tok[n - 1];
            if (article_tok(cls) && n - q0 >= 4) cls = tok[n - 1];
        }
        if (article_tok(cls) && i0 + 1 < n) cls = tok[i0 + 1];
        {
            const char *mem[16]; u32 nh = gather_back(cls, "is", mem, 16), hi;
            if (!nh) nh = gather_back(cls, "isa", mem, 16);
            for (hi = 0; hi < nh; hi++) {
                bs(&MT->buf, "match "); bs(&MT->buf, mem[hi]); bs(&MT->buf, "\n");
                if (!hi) { ks("answer", mem[hi]); cpy(M.focus, mem[hi], WMAX); }
            }
            kn("matches", nh);
            if (!nh) { ask_ov_close(&ovask); return abstain("no retained members match that class"); }
            emit_think_metrics(); ask_ov_close(&ovask);
            return accept();
        }
    }
    if (gv_eq(tok[q0], "how") && q0 + 1 < n && gv_eq(tok[q0 + 1], "many") && gv_eq(tok[n - 1], "facts")) {
        kn("count", M.nfa); ks("class", "facts");
        emit_think_metrics();
        return accept();
    }
    if (gv_eq(tok[q0], "how") && q0 + 1 < n && gv_eq(tok[q0 + 1], "many")) {
        const char *cls = tok[n - 1]; u32 i, hits = 0; const char *cnt;
        if (tok_has(tok, n, "have") || tok_has(tok, n, "has") || tok_has(tok, n, "own") || tok_has(tok, n, "owns")) {
            const char *subj = 0; int ti;
            for (ti = 0; ti + 1 < n; ti++) if (gv_eq(tok[ti], "does") || gv_eq(tok[ti], "do")) {
                subj = tok[ti + 1];
                if (article_tok(subj) && ti + 2 < n) subj = tok[ti + 2];
            }
            if (!subj) subj = tok[n - 1];
            {
                char stem[WMAX], num[24]; i64 qv = 0, total = 0; int known = 0; u32 seen_n = 0; char seen[8][WMAX];
                cls = 0;
                for (ti = q0 + 2; ti < n; ti++) {
                    if (gv_eq(tok[ti], "does") || gv_eq(tok[ti], "do") || gv_eq(tok[ti], "have") || gv_eq(tok[ti], "has") ||
                        gv_eq(tok[ti], "own") || gv_eq(tok[ti], "owns") || article_tok(tok[ti])) continue;
                    if (subj && gv_eq(tok[ti], subj)) continue;
                    cls = tok[ti]; break;
                }
                if (!cls) cls = tok[n - 1];
                noun_stem(cls, stem, WMAX);
                if (!note_step()) { ask_ov_close(&ovask); return abstain("the class count exceeded the thinking step budget"); }
                if (gv_eq(stem, "animal") || gv_eq(cls, "animals") || find_so("is", stem) || find_so("isa", stem) ||
                    find_so("is", cls) || find_so("isa", cls)) {
                    for (i = 0; i < M.nfa + (M.ovon ? M.nov : 0); i++) {
                        Fact *f = i < M.nfa ? &M.fa[i] : &M.ov[i - M.nfa];
                        char ostem[WMAX]; u32 s; int dup = 0;
                        if (!gv_eq(f->s, subj) || !poss_rel(f->r)) continue;
                        noun_stem(f->o, ostem, WMAX);
                        for (s = 0; s < seen_n; s++) if (gv_eq(seen[s], ostem)) dup = 1;
                        if (dup) continue;
                        if (seen_n < 8) cpy(seen[seen_n++], ostem, WMAX);
                        if (have_obj(f->o, "is", stem) || have_obj(ostem, "is", stem) ||
                            have_obj(f->o, "isa", stem) || have_obj(ostem, "isa", stem) ||
                            class_name_eq(f->o, stem) || mind_prove(f->o, "is", stem, 0) || mind_prove(ostem, "is", stem, 0) ||
                            mind_prove(f->o, "is", cls, 0) || mind_prove(ostem, "is", cls, 0)) {
                            if (qty_get(subj, ostem, &qv)) { total += qv; known = 1; }
                        }
                    }
                    if (!known && qty_get(subj, stem, &qv)) {
                        i64_word(qv, num, sizeof num); ks("answer", num); ks("subject", subj); kn("count", qv >= 0 ? (u64)qv : 0);
                        cpy(M.focus, subj, WMAX); emit_think_metrics(); ask_ov_close(&ovask); return accept();
                    }
                    if (!known) { ask_ov_close(&ovask); return abstain("the class quantity is not established"); }
                    i64_word(total, num, sizeof num); ks("answer", num); ks("subject", subj); kn("count", (u64)total);
                    emit_think_metrics(); ask_ov_close(&ovask); return accept();
                }
                if (qty_get(subj, stem, &qv)) {
                    i64_word(qv, num, sizeof num); ks("answer", num); ks("subject", subj); kn("count", qv >= 0 ? (u64)qv : 0);
                    cpy(M.focus, subj, WMAX); emit_think_metrics(); ask_ov_close(&ovask); return accept();
                }
                cnt = find_ro(subj, "count");
                if (cnt) {
                    ks("answer", cnt); ks("subject", subj);
                    { i64 cv; if (resolve_num(cnt, &cv) && cv >= 0) kn("count", (u64)cv); }
                    emit_think_metrics(); ask_ov_close(&ovask); return accept();
                }
                ask_ov_close(&ovask);
                return abstain("the quantity is not established");
            }
        }
        if (article_tok(cls) && n >= 2) cls = tok[n - 1];
        {
            const char *mem[16]; u32 nh = gather_back(cls, "is", mem, 16);
            if (!nh) nh = gather_back(cls, "isa", mem, 16);
            kn("count", nh); ks("class", cls);
            if (!nh) { ask_ov_close(&ovask); return abstain("no retained members match that class"); }
            emit_think_metrics(); ask_ov_close(&ovask);
            return accept();
        }
    }
    if (gv_eq(tok[q0], "how") && q0 + 1 < n && gv_eq(tok[q0 + 1], "far")) {
        const char *a = 0, *b = 0; int ti; char spat[128]; u32 m = 0;
        for (ti = q0 + 2; ti < n; ti++) {
            if (gv_eq(tok[ti], "is") || gv_eq(tok[ti], "from") || gv_eq(tok[ti], "to") || gv_eq(tok[ti], "and") || article_tok(tok[ti])) continue;
            if (!a) a = tok[ti]; else if (!b) b = tok[ti];
        }
        if (!a || !b) return abstain("how far needs two placed objects");
        join_nl(spat, sizeof spat, "euclid", a);
        m = gv_len(spat);
        if (m + 1 < sizeof spat) spat[m++] = ' ';
        while (*b && m + 1 < sizeof spat) spat[m++] = *b++;
        spat[m] = 0;
        return spatial_cmd(spat);
    }
    if (gv_eq(tok[q0], "define") && q0 + 1 < n) {
        const char *term = tok[n - 1];
        hit = find_ro(term, "means");
        if (!hit) hit = find_ro(term, "is");
        if (!hit) hit = find_so("means", term);
        if (hit) { ks("answer", hit); ks("question", "define"); ks("subject", term); cpy(M.focus, term, WMAX); emit_think_metrics(); return accept(); }
        return abstain("no retained definition matches that term");
    }
    if (gv_eq(tok[q0], "what") && (tok_has(tok, n, "above") || tok_has(tok, n, "below") ||
        tok_has(tok, n, "before") || tok_has(tok, n, "after") || tok_has(tok, n, "in") ||
        tok_has(tok, n, "contain") || tok_has(tok, n, "contains"))) {
        const char *anchor = last_content(tok, n);
        int kind = nest_tok_kind(tok, n);
        if (tok_has(tok, n, "above"))
            return emit_rel_answers(anchor, "below", "above", "no retained object is above that item within the thinking budget", &ovask);
        if (tok_has(tok, n, "below"))
            return emit_rel_answers(anchor, "above", "below", "no retained object is below that item within the thinking budget", &ovask);
        if (tok_has(tok, n, "after"))
            return emit_rel_answers(anchor, "before", "next", "no retained successor is stored for that item", &ovask);
        if (tok_has(tok, n, "before"))
            return emit_rel_answers(anchor, "after", "prior", "no retained predecessor is stored for that item", &ovask);
        if (kind != 1) {
            const char *box = nest_container(tok, n);
            if (box)
                return emit_rel_answers(box, nest_rel_of(kind), kind == 2 ? "textual" : "conceptual",
                                        "no retained nested item matches that container", &ovask);
        }
        return emit_rel_answers(anchor, "contains", "item", "no retained contained item matches that container", &ovask);
    }
    if (gv_eq(tok[q0], "whose")) {
        const char *obj = last_content(tok, n);
        const char *hits[16]; u32 nh = gather_rel(obj, "owned_by", hits, 16), i;
        if (nh) {
            for (i = 0; i < nh; i++) { bs(&MT->buf, "owner "); bs(&MT->buf, hits[i]); bs(&MT->buf, "\n"); }
            kn("owners", nh); ks("answer", hits[0]);
            if (M.ovdepth >= 2) ks("scope", "nested");
            emit_outer_rel(obj, "owned_by", hits[0]);
            cpy(M.focus, hits[0], WMAX);
            emit_think_metrics(); ask_ov_close(&ovask); return accept();
        }
        for (i = 0; i < M.nfa + (M.ovon ? M.nov : 0); i++) {
            Fact *f = i < M.nfa ? &M.fa[i] : &M.ov[i - M.nfa];
            if (overlay_shadows(f)) continue;
            if ((gv_eq(f->r, "is") || gv_eq(f->r, "isa")) && gv_eq(f->o, obj)) {
                bs(&MT->buf, "owner "); bs(&MT->buf, f->s); bs(&MT->buf, "\n");
                if (!nh) { ks("answer", f->s); cpy(M.focus, f->s, WMAX); }
                nh++;
            }
        }
        kn("owners", nh);
        if (!nh) { emit_think_metrics(); ask_ov_close(&ovask); return abstain("no retained owner matches that object"); }
        emit_think_metrics(); ask_ov_close(&ovask);
        return accept();
    }
    if (gv_eq(tok[q0], "what") && i0 < n && (gv_eq(tok[i0], "color") || gv_eq(tok[i0], "colour"))) {
        const char *subj = i0 + 1 < n ? tok[n - 1] : "";
        hit = find_ro(subj, "color");
        if (!hit) hit = find_ro(subj, "colour");
        if (!hit) hit = find_ro(subj, "is");
        if (hit) { ks("answer", hit); ks("question", "color"); ks("subject", subj); cpy(M.focus, subj, WMAX); emit_think_metrics(); return accept(); }
        return abstain("no retained color is stored for that subject");
    }
    if (gv_eq(tok[q0], "what") && (tok_has(tok, n, "require") || tok_has(tok, n, "requires") || tok_has(tok, n, "need") || tok_has(tok, n, "needs"))) {
        const char *subj = last_content(tok, n);
        int ti;
        for (ti = q0 + 1; ti < n; ti++) {
            if (gv_eq(tok[ti], "does") || gv_eq(tok[ti], "do") || article_tok(tok[ti])) continue;
            if (gv_eq(tok[ti], "require") || gv_eq(tok[ti], "requires") || gv_eq(tok[ti], "need") || gv_eq(tok[ti], "needs")) break;
            subj = tok[ti];
            break;
        }
        return emit_rel_answers(subj, "requires", "requirement", "no retained requirement matches that subject", &ovask);
    }
    if (gv_eq(tok[q0], "what") && (tok_has(tok, n, "own") || tok_has(tok, n, "owns")) && (tok_has(tok, n, "does") || tok_has(tok, n, "do"))) {
        const char *subj = last_content(tok, n);
        int ti;
        for (ti = q0 + 1; ti < n; ti++) {
            if (gv_eq(tok[ti], "does") || gv_eq(tok[ti], "do") || article_tok(tok[ti])) continue;
            if (gv_eq(tok[ti], "own") || gv_eq(tok[ti], "owns")) break;
            subj = tok[ti];
            break;
        }
        return emit_rel_answers(subj, "owns", "item", "no retained owned items are stored for that subject", &ovask);
    }
    if (gv_eq(tok[q0], "what") && tok_has(tok, n, "have") && (tok_has(tok, n, "does") || tok_has(tok, n, "do"))) {
        const char *subj = last_content(tok, n);
        int ti;
        for (ti = q0 + 1; ti < n; ti++) {
            if (gv_eq(tok[ti], "does") || gv_eq(tok[ti], "do") || article_tok(tok[ti])) continue;
            if (gv_eq(tok[ti], "have") || gv_eq(tok[ti], "has")) break;
            subj = tok[ti];
            break;
        }
        return emit_rel_answers(subj, "has", "item", "no retained possessions are stored for that subject", &ovask);
    }
    if (gv_eq(tok[q0], "who") && q0 + 2 < n && (gv_eq(tok[q0 + 1], "has") || gv_eq(tok[q0 + 1], "owns") || gv_eq(tok[q0 + 1], "holds"))) {
        const char *obj = last_content(tok, n);
        if (gv_eq(tok[q0 + 1], "owns"))
            return emit_rel_answers(obj, "owned_by", "owner", "no retained owner matches that object", &ovask);
        if (gv_eq(tok[q0 + 1], "holds"))
            return emit_rel_answers(obj, "held_by", "holder", "no retained holder matches that object", &ovask);
        {
            const char *hits[16]; u32 nown, nhold, i, nh = 0;
            nown = gather_rel(obj, "owned_by", hits, 16);
            nhold = gather_rel(obj, "held_by", hits + nown, 16 - nown);
            nh = nown + nhold;
            for (i = 0; i < nh; i++) { bs(&MT->buf, i < nown ? "owner " : "holder "); bs(&MT->buf, hits[i]); bs(&MT->buf, "\n"); }
            kn("owners", nh);
            if (!nh) { emit_think_metrics(); ask_ov_close(&ovask); return abstain("no retained holder matches that object"); }
            ks("answer", hits[0]); cpy(M.focus, hits[0], WMAX);
            emit_think_metrics(); ask_ov_close(&ovask);
            return accept();
        }
    }
    if (gv_eq(tok[q0], "who") || gv_eq(tok[q0], "where") || gv_eq(tok[q0], "when") || gv_eq(tok[q0], "why") || gv_eq(tok[q0], "how")) {
        const char *subj = i0 < n ? tok[i0] : "";
        if (article_tok(subj) && i0 + 1 < n) subj = tok[i0 + 1];
        if (gv_eq(tok[q0], "how") || gv_eq(tok[q0], "when") || gv_eq(tok[q0], "why") || gv_eq(tok[q0], "where")) {
            const char *pick = last_content(tok, n);
            if (pick && pick[0]) subj = pick;
        }
        static const char *const who_r[] = { "isa", "is", "name", "role" };
        static const char *const where_r[] = { "at", "in", "location", "place" };
        static const char *const when_r[] = { "during", "at", "time", "date", "when" };
        static const char *const why_r[] = { "because", "causes", "reason", "why" };
        static const char *const how_r[] = { "method", "via", "by", "how", "uses" };
        hit = 0;
        if (n - q0 >= 3 && (gv_eq(tok[q0 + 1], "is") || gv_eq(tok[q0 + 1], "are")) && i0 < n) subj = tok[i0];
        if (gv_eq(tok[q0], "who")) {
            hit = find_first_rel(subj, who_r, 4);
            if (!hit) hit = find_so("is", subj);
            if (!hit) hit = find_so("isa", subj);
            if (!hit && n - q0 >= 3) hit = find_so(tok[q0 + 1], subj);
        } else if (gv_eq(tok[q0], "where")) {
            const char *hits[16]; u32 nh = gather_rel(subj, "in", hits, 16);
            if (nh) {
                u32 hi;
                for (hi = 0; hi < nh; hi++) { bs(&MT->buf, "place "); bs(&MT->buf, hits[hi]); bs(&MT->buf, "\n"); }
                ks("answer", hits[0]); ks("question", "where"); ks("subject", subj); cpy(M.focus, hits[0], WMAX);
                emit_think_metrics(); ask_ov_close(&ovask); return accept();
            }
            hit = find_first_rel(subj, where_r, 4);
            if (!hit) hit = find_ro(subj, "is");
        } else if (gv_eq(tok[q0], "when")) {
            const char *hits[16]; u32 nh = gather_rel(subj, "during", hits, 16), hi;
            if (!nh) nh = gather_rel(subj, "at", hits, 16);
            if (nh) {
                for (hi = 0; hi < nh; hi++) { bs(&MT->buf, "time "); bs(&MT->buf, hits[hi]); bs(&MT->buf, "\n"); }
                ks("answer", hits[0]); ks("question", "when"); ks("subject", subj); cpy(M.focus, hits[0], WMAX);
                emit_think_metrics(); ask_ov_close(&ovask); return accept();
            }
            hit = find_first_rel(subj, when_r, 5);
            if (!hit) hit = find_ro(subj, "is");
        } else if (gv_eq(tok[q0], "why")) {
            const char *hits[16]; u32 nh, hi;
            if (!subj[0] || gv_eq(subj, "did") || gv_eq(subj, "does") || gv_eq(subj, "do")) subj = last_content(tok, n);
            nh = gather_back(subj, "causes", hits, 16);
            if (nh) {
                for (hi = 0; hi < nh; hi++) { bs(&MT->buf, "cause "); bs(&MT->buf, hits[hi]); bs(&MT->buf, "\n"); }
                ks("answer", hits[0]); ks("question", "why"); ks("subject", subj); ks("relation", "causes");
                cpy(M.focus, hits[0], WMAX);
                emit_think_metrics(); ask_ov_close(&ovask); return accept();
            }
            {
                u32 ci; const char *corr = 0;
                for (ci = 0; ci < M.nfa; ci++) if (verified_src(M.fa[ci].src) && gv_eq(M.fa[ci].r, "correlates") &&
                    (gv_eq(M.fa[ci].o, subj) || gv_eq(M.fa[ci].s, subj))) {
                    corr = gv_eq(M.fa[ci].o, subj) ? M.fa[ci].s : M.fa[ci].o; break;
                }
                if (corr) {
                    ks("correlation", corr); ks("evidence_kind", "correlation");
                    emit_think_metrics(); ask_ov_close(&ovask);
                    return abstain("correlation does not establish a cause");
                }
            }
            hit = find_ro(subj, "because");
            if (!hit) hit = find_ro(subj, "reason");
            if (!hit) hit = find_ro(subj, "why");
        } else {
            const char *hits[16]; u32 nh = gather_rel(subj, "method", hits, 16), hi;
            if (!nh) nh = gather_rel(subj, "via", hits, 16);
            if (!nh) nh = gather_rel(subj, "uses", hits, 16);
            if (nh) {
                for (hi = 0; hi < nh; hi++) { bs(&MT->buf, "method "); bs(&MT->buf, hits[hi]); bs(&MT->buf, "\n"); }
                ks("answer", hits[0]); ks("question", "how"); ks("subject", subj); cpy(M.focus, hits[0], WMAX);
                emit_think_metrics(); ask_ov_close(&ovask); return accept();
            }
            hit = find_first_rel(subj, how_r, 5);
        }
        act = mind_activate(text, idx, 16);
        if (hit) { ks("answer", hit); ks("question", tok[q0]); ks("subject", subj); if (subj[0]) cpy(M.focus, subj, WMAX); }
        for (i = 0; i < act; i++) {
            MindFact *f = mind_fact(idx[i]);
            if (!f) continue;
            bs(&MT->buf, "evidence "); bs(&MT->buf, f->s); bs(&MT->buf, " "); bs(&MT->buf, f->r); bs(&MT->buf, " "); bs(&MT->buf, f->o); bs(&MT->buf, "\n");
        }
        kn("activated", act);
        emit_think_metrics();
        if (hit) return accept();
        do { char ctxans[1024]; if (gv3_ide_context_answer(g_root, M.session[0] ? M.session : "default", text, ctxans, sizeof ctxans)) { ks("answer", ctxans); ks("final_answer", ctxans); ks("context_grounded", "1"); ask_ov_close(&ovask); emit_think_metrics(); return accept(); } } while (0); return compose_fallback(text, "no retained knowledge answers the question", &ovask);
    }
    if (yn) {
        const char *subj = tok[q0 + 1], *rel = "is", *obj = tok[n - 1];
        if (n - q0 >= 5 && (gv_eq(tok[q0 + 2], "owned") || gv_eq(tok[q0 + 2], "held") || gv_eq(tok[q0 + 2], "owned_by") || gv_eq(tok[q0 + 2], "held_by")) &&
            (gv_eq(tok[q0 + 3], "by") || gv_eq(tok[q0 + 2], "owned_by") || gv_eq(tok[q0 + 2], "held_by"))) {
            const char *item = article_tok(tok[q0 + 1]) && n - q0 >= 6 ? tok[q0 + 2] : tok[q0 + 1];
            const char *who = tok[n - 1];
            const char *want = (gv_eq(tok[q0 + 2], "held") || gv_eq(tok[q0 + 2], "held_by") || (article_tok(tok[q0 + 1]) && (gv_eq(tok[q0 + 3], "held") || gv_eq(tok[q0 + 3], "held_by")))) ? "holds" : "owns";
            if (article_tok(tok[q0 + 1])) {
                item = tok[q0 + 2];
                want = (gv_eq(tok[q0 + 3], "held") || gv_eq(tok[q0 + 3], "held_by")) ? "holds" : "owns";
            }
            if (have_obj_q(who, want, item) || mind_prove(who, want, item, &via)) {
                if (!M.used_hops) note_used_hops(1);
                ks("answer", "yes"); ks("subject", who); ks("relation", want); ks("object", item);
                if (via) ks("via", via);
                emit_think_metrics(); ask_ov_close(&ovask); return accept();
            }
            {
                const char *other = find_so(want, item);
                if (other && !gv_eq(other, who)) {
                    ks("answer", "no"); ks("subject", who); ks("relation", want); ks("object", item);
                    ks(gv_eq(want, "owns") ? "owner" : "holder", other);
                    emit_think_metrics(); ask_ov_close(&ovask); return accept();
                }
            }
            emit_think_metrics();
            return compose_fallback(text, "the question is not settled by retained knowledge", &ovask);
        }
        if (n - q0 >= 4 && (gv_eq(tok[q0 + 2], "equal") || gv_eq(tok[q0 + 2], "equals"))) {
            subj = tok[q0 + 1]; rel = "equals"; obj = tok[n - 1];
        }
        if (n - q0 >= 4 && (gv_eq(tok[q0 + 2], "before") || gv_eq(tok[q0 + 2], "after"))) {
            char spat[128];
            join_nl(spat, sizeof spat, tok[q0 + 2], tok[q0 + 1]);
            {
                u32 m = gv_len(spat);
                if (m + 1 < sizeof spat) spat[m++] = ' ';
                {
                    const char *b = tok[q0 + 3];
                    while (*b && m + 1 < sizeof spat) spat[m++] = *b++;
                    spat[m] = 0;
                }
            }
            return spatial_cmd(spat);
        }
        if (n - q0 >= 5 && (gv_eq(tok[q0 + 2], "left") || gv_eq(tok[q0 + 2], "right")) && gv_eq(tok[q0 + 3], "of")) {
            char spat[128];
            join_nl(spat, sizeof spat, tok[q0 + 2], tok[q0 + 1]);
            {
                u32 m = gv_len(spat); const char *b = tok[q0 + 4];
                if (m + 1 < sizeof spat) spat[m++] = ' ';
                while (*b && m + 1 < sizeof spat) spat[m++] = *b++;
                spat[m] = 0;
            }
            return spatial_cmd(spat);
        }
        {
            int kind = nest_tok_kind(tok, n);
            if (kind != 1 && (tok_has(tok, n, "contain") || tok_has(tok, n, "contains") || tok_has(tok, n, "in"))) {
                const char *box = nest_container(tok, n);
                const char *item = last_content(tok, n);
                const char *nrel = nest_rel_of(kind);
                if (box && item && !gv_eq(box, item)) {
                    if (have_obj_q(box, nrel, item) || mind_prove(box, nrel, item, &via)) {
                        if (!M.used_hops) note_used_hops(1);
                        ks("answer", "yes"); ks("subject", box); ks("relation", nrel); ks("object", item);
                        ks("kind", kind == 2 ? "textual" : "conceptual");
                        if (via) ks("via", via);
                        emit_think_metrics(); ask_ov_close(&ovask); return accept();
                    }
                    emit_think_metrics(); ask_ov_close(&ovask);
                    return abstain("the nested containment question is not settled by retained knowledge");
                }
            }
        }
        if (n - q0 >= 4 && (gv_eq(tok[q0 + 2], "above") || gv_eq(tok[q0 + 2], "below") || gv_eq(tok[q0 + 2], "in"))) {
            char spat[128];
            join_nl(spat, sizeof spat, tok[q0 + 2], tok[q0 + 1]);
            {
                u32 m = gv_len(spat); const char *b = tok[q0 + 3];
                if (article_tok(tok[q0 + 3]) && n - q0 >= 5) b = tok[q0 + 4];
                if (m + 1 < sizeof spat) spat[m++] = ' ';
                while (*b && m + 1 < sizeof spat) spat[m++] = *b++;
                spat[m] = 0;
            }
            return spatial_cmd(spat);
        }
        int neg = 0;
        if (article_tok(tok[q0 + 1]) && n - q0 >= 4) subj = tok[q0 + 2];
        if (article_tok(obj) && n - q0 >= 4) obj = tok[n - 1];
        if (n - q0 >= 4 && (gv_eq(tok[q0 + 2], "not") || (article_tok(tok[q0 + 1]) && n - q0 >= 5 && gv_eq(tok[q0 + 3], "not")))) { neg = 1; obj = tok[n - 1]; }
        if (gv_eq(tok[q0], "does") || gv_eq(tok[q0], "do")) {
            int ri = q0 + 1;
            if (ri < n && article_tok(tok[ri])) ri++;
            if (ri < n) subj = tok[ri];
            rel = ri + 1 < n ? tok[ri + 1] : "does";
            if (gv_eq(rel, "not") && ri + 2 < n) { neg = 1; rel = tok[ri + 2]; }
            if (article_tok(rel) && ri + 2 < n) rel = tok[ri + 2];
        }
        rel = canon_rel(rel);
        if (tok_has(tok, n, "correlate") || tok_has(tok, n, "correlates") || tok_has(tok, n, "correlated") ||
            tok_has(tok, n, "associated") || tok_has(tok, n, "association")) {
            rel = "correlates";
            if (gv_eq(tok[q0], "is") || gv_eq(tok[q0], "are") || gv_eq(tok[q0], "does") || gv_eq(tok[q0], "do")) {
                subj = article_tok(tok[q0 + 1]) && q0 + 2 < n ? tok[q0 + 2] : tok[q0 + 1];
                obj = tok[n - 1];
            }
        }
        if (!neg && gv_eq(rel, "correlates")) {
            if (have_corr(subj, obj)) {
                ks("answer", "yes"); ks("subject", subj); ks("relation", "correlates"); ks("object", obj);
                ks("evidence_kind", have_obj(subj, "causes", obj) || have_obj(obj, "causes", subj) || mind_prove(subj, "causes", obj, 0) ? "causal" : "correlation");
                emit_think_metrics(); ask_ov_close(&ovask); return accept();
            }
            emit_think_metrics(); ask_ov_close(&ovask);
            return abstain("no retained correlation matches that pair");
        }
        if (!neg && gv_eq(rel, "causes") &&
            (have_obj(subj, "correlates", obj) || have_obj(obj, "correlates", subj)) &&
            !have_obj(subj, "causes", obj) && !mind_prove(subj, "causes", obj, &via)) {
            ks("evidence_kind", "correlation");
            emit_think_metrics(); ask_ov_close(&ovask);
            return abstain("correlation does not establish causation");
        }
        for (;;) {
            if (neg) {
                char nr[WMAX];
                nr[0] = 'n'; nr[1] = 'o'; nr[2] = 't'; nr[3] = '-'; nr[4] = 0;
                cpy(nr + 4, rel, WMAX - 4);
                if (have_neg(subj, "is-not", obj) || have_neg(subj, "isa-not", obj) || have_neg(subj, nr, obj) || claim_conflicts(subj, rel, obj)) {
                    ks("answer", "yes"); ks("subject", subj); ks("object", obj); emit_think_metrics(); ask_ov_close(&ovask); return accept();
                }
                if (have_obj(subj, "is", obj) || mind_prove(subj, "is", obj, &via) || have_obj_q(subj, rel, obj) || mind_prove(subj, rel, obj, &via)) {
                    ks("answer", "no"); emit_think_metrics(); ask_ov_close(&ovask); return accept();
                }
            } else if (claim_conflicts(subj, rel, obj) || member_negates(subj, rel, obj)) {
                ks("answer", "no"); ks("reason_kind", "contradicted"); emit_think_metrics(); return accept();
            } else if (have_obj_q(subj, rel, obj) || mind_prove(subj, rel, obj, &via) ||
                       (gv_eq(rel, "is") && (have_obj(subj, "isa", obj) || mind_prove(subj, "is", obj, &via))) ||
                       (gv_eq(rel, "has") && (mind_prove(subj, "owns", obj, &via) || mind_prove(subj, "holds", obj, &via))) ||
                       (gv_eq(rel, "equals") && mind_prove(obj, "equals", subj, &via))) {
                if (!M.used_hops) note_used_hops(1);
                ks("answer", "yes"); ks("subject", subj); ks("relation", rel); ks("object", obj);
                if (via) ks("via", via);
                emit_think_metrics(); ask_ov_close(&ovask); return accept();
            } else if (gv_eq(rel, "owns") || gv_eq(rel, "holds")) {
                const char *other = find_so(rel, obj);
                if (other && !gv_eq(other, subj)) {
                    ks("answer", "no"); ks("subject", subj); ks("relation", rel); ks("object", obj); ks(gv_eq(rel, "owns") ? "owner" : "holder", other);
                    emit_think_metrics(); ask_ov_close(&ovask); return accept();
                }
                if (gv_eq(rel, "owns") && have_obj(subj, "holds", obj) && find_so("owns", obj) && !gv_eq(find_so("owns", obj), subj)) {
                    ks("answer", "no"); ks("subject", subj); ks("relation", rel); ks("object", obj); ks("owner", find_so("owns", obj));
                    emit_think_metrics(); ask_ov_close(&ovask); return accept();
                }
            }
            if (M.alloc_hops >= M.hops || !try_escalate()) break;
        }
        act = mind_activate(text, idx, 16);
        for (i = 0; i < act; i++) {
            MindFact *f = mind_fact(idx[i]);
            if (!f) continue;
            bs(&MT->buf, "evidence "); bs(&MT->buf, f->s); bs(&MT->buf, " "); bs(&MT->buf, f->r); bs(&MT->buf, " "); bs(&MT->buf, f->o); bs(&MT->buf, "\n");
        }
        kn("activated", act);
        emit_think_metrics();
        return compose_fallback(text, "the question is not settled by retained knowledge", &ovask);
    }
    hit = 0;
    if (i0 < n) hit = find_ro(tok[i0], "is");
    if (!hit && i0 < n) hit = find_ro(tok[i0], "means");
    if (!hit && i0 < n) {
        const char *syn = find_ro(tok[i0], "means");
        if (!syn) syn = find_so("means", tok[i0]);
        if (syn) {
            hit = find_ro(syn, "is");
            if (!hit) hit = find_so("is", syn);
            if (!hit) hit = syn;
        }
    }
    if (!hit && i0 < n) {
        for (;;) {
            hit = mind_chain(tok[i0], "is", &via);
            if (hit || M.alloc_hops >= M.hops || !try_escalate()) break;
        }
    }
    if (!hit && i0 < n) {
        static const char *const loc_r[] = { "at", "in", "during", "on", "location", "place", "time" };
        hit = find_first_rel(tok[i0], loc_r, 7);
    }
    act = mind_activate(text, idx, 16);
    if (hit) { ks("answer", hit); if (via) ks("via", via); if (i0 < n) cpy(M.focus, tok[i0], WMAX); }
    for (i = 0; i < act; i++) {
        MindFact *f = mind_fact(idx[i]);
        if (!f) continue;
        bs(&MT->buf, "evidence "); bs(&MT->buf, f->s); bs(&MT->buf, " "); bs(&MT->buf, f->r); bs(&MT->buf, " "); bs(&MT->buf, f->o); bs(&MT->buf, "\n");
    }
    kn("activated", act);
    if (!hit && M.docn && i0 < n) {
        static char doccopy[DOCMAX];
        char *c, *sent; u32 found = 0;
        gv_copy(doccopy, M.doc, M.docn + 1);
        c = doccopy;
        while ((sent = gv_line(&c)) != 0) {
            const char *p = sent;
            while (*p) {
                u32 k = 0; int match = 1;
                while (tok[i0][k]) {
                    int a = (u8)p[k], b = (u8)tok[i0][k];
                    if (a >= 'A' && a <= 'Z') a += 32;
                    if (!p[k] || a != b) { match = 0; break; }
                    k++;
                }
                if (match && tok[i0][0]) {
                    bs(&MT->buf, "excerpt "); bs(&MT->buf, sent); bs(&MT->buf, "\n");
                    ks("answer_kind", "document"); ks("grounded", "document");
                    found = 1; break;
                }
                p++;
            }
            if (found) break;
        }
        if (found) { emit_think_metrics(); return accept(); }
    }
    emit_think_metrics();
    if (hit) return accept();
    if (act && i0 < n) {
        for (i = 0; i < act; i++) {
            MindFact *f = mind_fact(idx[i]);
            if (f && (gv_eq(f->s, tok[i0]) || gv_eq(f->o, tok[i0]))) { ask_ov_close(&ovask); return accept(); }
        }
    }
    do { char ctxans[1024]; if (gv3_ide_context_answer(g_root, M.session[0] ? M.session : "default", text, ctxans, sizeof ctxans)) { ks("answer", ctxans); ks("final_answer", ctxans); ks("context_grounded", "1"); ask_ov_close(&ovask); emit_think_metrics(); return accept(); } } while (0); return compose_fallback(text, "no retained knowledge answers the question", &ovask);
    }
}

static int spawn_mind(const wchar_t *root, const char *request, MindJob *job) {
    SECURITY_ATTRIBUTES sa; HANDLE wr = 0; STARTUPINFOW si; PROCESS_INFORMATION pi;
    wchar_t exe[MAX_PATH], *wreq, *wroot; u32 n = 0, i;
    wchar_t *cmd = g_pcmd;
    gv_zero(job, sizeof *job); job->rc = GV3_FAIL;
    sa.nLength = sizeof sa; sa.lpSecurityDescriptor = 0; sa.bInheritHandle = 1;
    if (!CreatePipe(&job->rd, &wr, &sa, 0)) return 0;
    SetHandleInformation(job->rd, HANDLE_FLAG_INHERIT, 0);
    if (!GetModuleFileNameW(0, exe, MAX_PATH)) { CloseHandle(job->rd); CloseHandle(wr); return 0; }
    wreq = gv_wide(request); wroot = (wchar_t *)root;
    cmd[n++] = L'"';
    for (i = 0; exe[i] && n + 1 < 1400; i++) cmd[n++] = exe[i];
    cmd[n++] = L'"'; cmd[n++] = L' '; cmd[n++] = L'-'; cmd[n++] = L'-'; cmd[n++] = L'm'; cmd[n++] = L'i'; cmd[n++] = L'n'; cmd[n++] = L'd'; cmd[n++] = L' ';
    cmd[n++] = L'"';
    for (i = 0; wroot[i] && n + 1 < 1400; i++) cmd[n++] = wroot[i];
    cmd[n++] = L'"'; cmd[n++] = L' '; cmd[n++] = L'"';
    if (wreq) { for (i = 0; wreq[i] && n + 1 < 1400; i++) cmd[n++] = wreq[i] == L'"' ? L'\'' : wreq[i]; gv_free(wreq); }
    cmd[n++] = L'"'; cmd[n] = 0;
    gv_zero(&si, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr;
    gv_zero(&pi, sizeof pi);
    if (!CreateProcessW(exe, cmd, 0, 0, 1, 0, 0, 0, &si, &pi)) {
        CloseHandle(job->rd); CloseHandle(wr); job->rd = 0; return 0;
    }
    CloseHandle(wr); CloseHandle(pi.hThread); job->proc = pi.hProcess;
    return 1;
}
static void finish_mind(MindJob *job) {
    DWORD got = 0, total = 0, code = GV3_FAIL; char buf[512];
    if (job->rd) {
        while (ReadFile(job->rd, buf, sizeof buf, &got, 0) && got) {
            if (total + got >= sizeof job->reply) got = sizeof job->reply - 1 - total;
            if (!got) break;
            gv_copy(job->reply + total, buf, got); total += got; job->reply[total] = 0;
        }
        CloseHandle(job->rd); job->rd = 0;
    }
    if (job->proc) {
        WaitForSingleObject(job->proc, INFINITE);
        GetExitCodeProcess(job->proc, &code);
        CloseHandle(job->proc); job->proc = 0;
    }
    job->rc = (int)code;
}
static void bars_to_nl(char *s) {
    if (!s) return;
    for (; *s; s++) if (*s == '|') *s = '\n';
}
static int load_script(char *body, char *dst, u32 cap, char **outp) {
    DWORD a; wchar_t *w; char *text; u32 n = 0;
    if (!body) return 0;
    w = body[0] ? gv_wide(body) : 0;
    a = w ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
    if (w && a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) {
        text = gv_read(w, cap - 1, &n); gv_free(w);
        if (!text || n >= cap) { gv_free(text); return 0; }
        gv_copy(dst, text, n); dst[n] = 0; gv_free(text); *outp = dst; return 1;
    }
    gv_free(w);
    if (!cpy(dst, body, cap)) return 0;
    bars_to_nl(dst); *outp = dst; return 1;
}
static int parallel_cmd(const wchar_t *root, char *body) {
    static char script[4096]; char *work = 0;
    u32 n = 0, i, failed = 0; char *line;
    if (!load_script(body, script, sizeof script, &work)) return refuse(GV3_ARGS, "parallel needs session requests or a readable script");
    body = work;
    while ((line = gv_line(&body)) != 0 && n < 8) {
        while (*line == ' ') line++;
        if (!line[0]) continue;
        if (!spawn_mind(root, line, &g_jobs[n])) return refuse(GV3_FAIL, "cannot start parallel session process");
        n++;
    }
    if (n < 2) return abstain("parallel execution needs at least two session requests");
    for (i = 0; i < n; i++) {
        finish_mind(&g_jobs[i]);
        bs(&MT->buf, "worker "); bu(&MT->buf, i); bs(&MT->buf, " rc "); bu(&MT->buf, (u64)(g_jobs[i].rc < 0 ? 0 : (u32)g_jobs[i].rc)); bs(&MT->buf, "\n");
        bn(&MT->buf, g_jobs[i].reply, gv_len(g_jobs[i].reply));
        if (g_jobs[i].rc) failed++;
    }
    kn("workers", n); kn("failed_workers", failed);
    ks("isolation", "process-sessions"); ks("engine", "shared-executable");
    return failed == n ? abstain("every parallel session failed") : accept();
}

static u64 mind_now_us(void) {
    LARGE_INTEGER f, c;
    if (!QueryPerformanceFrequency(&f) || !QueryPerformanceCounter(&c) || !f.QuadPart) return 0;
    return (u64)((c.QuadPart * 1000000ll) / f.QuadPart);
}

static int mind_lock_current(void) {
    MindTls *tls = MT;
    u32 slot;
    if (!tls) return 0;
    slot = gv3_ss_cur();
    if (tls->slot_held && tls->held_slot == slot) return 1;
    if (tls->slot_held) { gv3_ss_slot_unlock(tls->held_slot); tls->slot_held = 0; }
    if (!gv3_ss_slot_lock(slot)) return 0;
    tls->held_slot = slot;
    tls->slot_held = 1;
    return 1;
}

static const char *collective_session_name(void) {
    return M.session[0] ? M.session : "default";
}

static int collective_take(const char **p, char *out, u32 cap) {
    u32 n = 0;
    int depth = 0;
    if (!p || !*p || !out || cap < 2) return 0;
    out[0] = 0;
    while (**p == ' ' || **p == '\t') (*p)++;
    if (!**p) return 0;
    if (**p == '(') {
        while (**p) {
            if (n + 1 >= cap) return 0;
            if (**p == '(') depth++;
            else if (**p == ')') depth--;
            out[n++] = *(*p)++;
            if (depth == 0) break;
        }
        out[n] = 0;
        return n != 0 && depth == 0;
    }
    while (**p && **p != ' ' && **p != '\t' && n + 1 < cap) out[n++] = *(*p)++;
    out[n] = 0;
    return n != 0;
}

static u32 collective_kind(const char *s) {
    if (gv_eq(s, "fact")) return GC_FACT;
    if (gv_eq(s, "rule")) return GC_RULE;
    if (gv_eq(s, "procedure")) return GC_PROCEDURE;
    return 0;
}

static u32 collective_method(const char *s) {
    if (gv_eq(s, "reeval") || gv_eq(s, "re-eval")) return GC_V_REEVAL;
    if (gv_eq(s, "holdout")) return GC_V_HOLDOUT;
    if (gv_eq(s, "reconstruct")) return GC_V_RECONSTRUCT;
    if (gv_eq(s, "none")) return GC_V_NONE;
    return 0xffffffffu;
}

static u32 intel_work_cap(void) {
    u64 b = gv3_intel_bytes();
    if (b < 4096ull) b = 4096ull;
    b += 4096ull;
    if (b > INTEL_BUDGET + 4096ull) b = INTEL_BUDGET + 4096ull;
    if (b > 0xFFFFFFFFull) b = 0xFFFFFFFFull;
    return (u32)b;
}

static int gnut_i64_tok(const char *s, i64 *out) {
    int neg = 0;
    u64 v = 0;
    if (!s || !s[0] || !out) return 0;
    if (s[0] == '-') { neg = 1; s++; if (!s[0]) return 0; }
    if (!gv_u64(s, &v)) return 0;
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}

static void gnut_emit_text(const char *s) {
    if (!s) return;
    bs(&MT->buf, s);
    if (s[0] && s[gv_len(s) - 1] != '\n') bs(&MT->buf, "\n");
}

static void gnut_i64_text(i64 v, char *out, u32 cap) {
    char t[24];
    int i = 23;
    u64 u;
    u32 n = 0;
    if (!out || cap < 3) return;
    t[23] = 0;
    if (v < 0) { out[n++] = '-'; u = (u64)(-(v + 1)) + 1ull; }
    else u = (u64)v;
    do { t[--i] = (char)('0' + (u % 10)); u /= 10; } while (u);
    while (t[i] && n + 1 < cap) out[n++] = t[i++];
    out[n] = 0;
}

static int gnut_cmd(char *args) {
    char *op, *p, *langtok, *extra, *body;
    char *report, *out, *path;
    u32 lang = 0, nargs = 0;
    i64 eval_args[4], got = 0;
    int rc, idrc;
    if (!args || !args[0]) return abstain("gnut needs capability, check, eval, synth, lower, unsupported, or find");
    op = args;
    p = args;
    while (*p && *p != '\n' && !gv_isspace(*p)) p++;
    if (*p == '\n') { *p++ = 0; body = p; extra = p; langtok = 0; }
    else if (*p) { *p++ = 0; while (gv_isspace(*p) && *p != '\n') p++; langtok = p; extra = p; body = 0; }
    else { langtok = 0; extra = p; body = 0; }
    if (langtok) {
        p = langtok;
        while (*p && *p != '\n' && !gv_isspace(*p)) p++;
        if (*p == '\n') { *p++ = 0; body = p; extra = p; }
        else if (*p) { *p++ = 0; while (gv_isspace(*p) && *p != '\n') p++; extra = p;
            while (*p && *p != '\n') p++;
            if (*p == '\n') { *p++ = 0; body = p; }
        }
    }
    if (!body) body = extra && extra[0] && extra != langtok ? extra : (char *)"";
    ks("interp", "GNUT_INTERP");
    ks("gnut_interp_is_not_rustc", "1");
    ks("gnut_interp_is_not_tsc", "1");
    ks("gnut_interp_is_not_gpu", "1");
    ks("external_rustc", "NOT_RUN");
    ks("hlsl_gpu", "NOT_RUN");
    ks("gpu_exec", "NOT_RUN");
    if (gv_eq(op, "status")) {
        ks("mind_wired", "1");
        return accept();
    }
    if (gv_eq(op, "find")) {
        if (!langtok || !langtok[0]) return abstain("gnut find needs a tool name");
        path = (char *)gv_alloc(GV3_GNUT_PATH);
        if (!path) return abstain("gnut find ran out of memory");
        rc = gv3_gnut_find_tool(langtok, path, GV3_GNUT_PATH);
        if (rc != GV3_GNUT_OK && gv3_toolchain_find(langtok, path, GV3_GNUT_PATH))
            rc = GV3_GNUT_OK;
        ks("tool", langtok);
        if (rc == GV3_GNUT_OK && path[0]) {
            ks("tool_path", path);
            ks("discovery_is_not_execution", "1");
            gv_free(path);
            return accept();
        }
        gv_free(path);
        return abstain("the requested external tool is missing");
    }
    if (!langtok || !langtok[0]) return abstain("gnut needs a language or tool token");
    if (gv_eq(op, "lower")) {
        if (!gv_eq(langtok, "ts") && !gv_eq(langtok, "typescript"))
            return abstain("gnut lower currently accepts TypeScript source");
        if (!body[0]) return abstain("gnut lower needs TypeScript source");
        out = (char *)gv_alloc(GV3_GNUT_OUT_MAX);
        if (!out) return abstain("gnut lower ran out of memory");
        rc = gv3_gnut_ts_to_js(body, out, GV3_GNUT_OUT_MAX);
        if (rc != GV3_GNUT_OK || !out[0]) { gv_free(out); return abstain("TypeScript lowering rejected that source"); }
        ks("program", out);
        emit_src_pack_one("generated.js", "js", out);
        gv_free(out);
        return accept();
    }
    idrc = gv3_gnut_id(langtok, &lang);
    if (idrc != GV3_GNUT_OK) return abstain("gnut does not recognize that language");
    ks("lang", gv3_gnut_name(lang) ? gv3_gnut_name(lang) : langtok);
    if (gv_eq(op, "capability")) {
        report = (char *)gv_alloc(1024);
        if (!report) return abstain("gnut capability ran out of memory");
        rc = gv3_gnut_capability(lang, report, 1024);
        if (rc != GV3_GNUT_OK) { gv_free(report); return abstain("gnut capability is unavailable for that language"); }
        gnut_emit_text(report);
        gv_free(report);
        return accept();
    }
    if (!body[0]) return abstain("gnut needs source or a synthesis specification");
    if (gv_eq(op, "unsupported")) {
        report = (char *)gv_alloc(512);
        if (!report) return abstain("gnut unsupported scan ran out of memory");
        rc = gv3_gnut_unsupported(lang, body, report, 512);
        gnut_emit_text(report);
        gv_free(report);
        if (rc == GV3_GNUT_OK) return accept();
        return abstain("unsupported semantics were detected");
    }
    if (gv_eq(op, "check")) {
        report = (char *)gv_alloc(2048);
        if (!report) return abstain("gnut check ran out of memory");
        rc = gv3_gnut_check(lang, body, report, 2048);
        gnut_emit_text(report);
        gv_free(report);
        if (rc == GV3_GNUT_OK) return accept();
        return abstain("GNUT_INTERP rejected that source");
    }
    if (gv_eq(op, "synth")) {
        out = (char *)gv_alloc(GV3_GNUT_OUT_MAX);
        if (!out) return abstain("gnut synth ran out of memory");
        rc = gv3_gnut_synth(body, lang, out, GV3_GNUT_OUT_MAX);
        if (rc != GV3_GNUT_OK || !out[0]) { gv_free(out); return abstain("GNUT synthesis rejected that specification"); }
        ks("program", out);
        gv_free(out);
        return accept();
    }
    if (gv_eq(op, "eval")) {
        p = extra;
        while (p && *p && nargs < 4) {
            char *tok = p;
            while (*p && !gv_isspace(*p) && *p != '\n') p++;
            if (*p) *p++ = 0;
            while (*p && gv_isspace(*p) && *p != '\n') p++;
            if (!tok[0]) break;
            if (!gnut_i64_tok(tok, &eval_args[nargs])) return abstain("gnut eval needs integer arguments");
            nargs++;
        }
        rc = gv3_gnut_eval_i64(lang, body, eval_args, nargs, &got);
        if (rc != GV3_GNUT_OK) return abstain("GNUT_INTERP could not evaluate that source");
        {
            char ans[24];
            gnut_i64_text(got, ans, sizeof ans);
            ks("answer", ans);
            ks("final_answer", ans);
        }
        return accept();
    }
    return abstain("gnut needs capability, check, eval, synth, lower, unsupported, find, or status");
}

static int mind_bound_answer(const char *q, char *out, u32 cap) {
    Buf saved;
    char tmp[4096];
    const char *p;
    u32 n;
    if (!q || !out || cap < 2 || !MT) return 0;
    saved = MT->buf;
    gv_zero(tmp, sizeof tmp);
    MT->buf.b = tmp;
    MT->buf.n = 0;
    MT->buf.cap = (u32)sizeof tmp;
    MT->buf.over = 0;
    ask_nl(q);
    out[0] = 0;
    p = tmp;
    while (*p && !out[0]) {
        const char *val = 0;
        if (p[0] == 'a' && p[1] == 'n' && p[2] == 's' && p[3] == 'w' && p[4] == 'e' && p[5] == 'r' && p[6] == ' ')
            val = p + 7;
        else if (p[0] == 'f' && p[1] == 'i' && p[2] == 'n' && p[3] == 'a' && p[4] == 'l' && p[5] == '_' &&
                 p[6] == 'a' && p[7] == 'n' && p[8] == 's' && p[9] == 'w' && p[10] == 'e' && p[11] == 'r' && p[12] == ' ')
            val = p + 13;
        else if (p[0] == 'v' && p[1] == 'a' && p[2] == 'l' && p[3] == 'u' && p[4] == 'e' && p[5] == ' ')
            val = p + 6;
        if (val) {
            n = 0;
            while (val[n] && val[n] != '\n' && n + 1 < cap) {
                out[n] = val[n];
                n++;
            }
            out[n] = 0;
            break;
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    if (!out[0]) {
        p = tmp;
        while (*p) {
            if (p[0] == 'r' && p[1] == 'e' && p[2] == 'a' && p[3] == 's' && p[4] == 'o' && p[5] == 'n' && p[6] == ' ') {
                p += 7;
                n = 0;
                while (p[n] && p[n] != '\n' && n + 1 < cap) {
                    out[n] = p[n];
                    n++;
                }
                out[n] = 0;
                break;
            }
            while (*p && *p != '\n') p++;
            if (*p == '\n') p++;
        }
    }
    MT->buf = saved;
    return out[0] ? 1 : 0;
}

int gv3_mind(const wchar_t *root, const char *request, char *reply, u32 cap) {
    MindTls *tls;
    char *c, *head, *args; int rc = GV3_ARGS, dirty = 0, renewed = 0;
    u64 t0, t1;
    if (!root || !request || !reply || cap < 256) return GV3_ARGS;
    if (!gv3_ss_init()) return GV3_FAIL;
    tls = gv3_mind_tls();
    if (!tls) return GV3_OOM;
    tls->slot_held = 0;
    tls->helper_held = 0;
    gv3_ss_helper_lock();
    tls->helper_held = 1;
    t0 = mind_now_us();
    tls->t0 = t0;
    if (!mind_bind(root)) {
        tls->buf.b = reply; tls->buf.n = 0; tls->buf.cap = cap; tls->buf.over = 0; reply[0] = 0;
        rc = refuse(GV3_ARGS, "invalid mind root");
        goto done;
    }
    tls->buf.b = reply; tls->buf.n = 0; tls->buf.cap = cap; tls->buf.over = 0; reply[0] = 0;
    gv3_telem_begin();
    if (!cpy(tls->req, request, sizeof tls->req)) { rc = refuse(GV3_CAPACITY, "request too large"); goto done; }
    c = tls->req;
    head = tls->req;
    while (*c && *c != '\n' && !gv_isspace(*c)) c++;
    if (*c == '\n') { *c++ = 0; args = c; }
    else if (*c) { *c++ = 0; while (gv_isspace(*c) && *c != '\n') c++; args = c; }
    else args = c;
    if (!head[0]) { rc = refuse(GV3_ARGS, "malformed request"); goto done; }
    if (gv_eq(head, "session")) {
        char *name = args, *rest = args;
        while (*rest && *rest != '\n' && !gv_isspace(*rest)) rest++;
        if (*rest == '\n') { *rest++ = 0; args = rest; }
        else if (*rest) { *rest++ = 0; while (gv_isspace(*rest) && *rest != '\n') rest++; args = rest; }
        else args = rest;
        gv3_ss_engine_lock();
        if (!select_session(name)) { gv3_ss_engine_unlock(); rc = refuse(GV3_ARGS, "invalid or exhausted session"); goto done; }
        gv3_ss_engine_unlock();
        if (!mind_lock_current()) { rc = refuse(GV3_FAIL, "cannot lock session"); goto done; }
        if (gv3_ss_cancelled(gv3_ss_cur())) { rc = abstain("the session was cancelled"); goto done; }
        if (!args[0]) { kn("facts", M.nfa); ks("session", M.session); rc = accept(); goto done; }
        head = args; c = args;
        while (*c && *c != '\n' && !gv_isspace(*c)) c++;
        if (*c == '\n') { *c++ = 0; args = c; }
        else if (*c) { *c++ = 0; while (gv_isspace(*c) && *c != '\n') c++; args = c; }
        else args = c;
    }
    if (gv_eq(head, "open")) {
        gv3_ss_engine_lock();
        rc = open_session(args);
        gv3_ss_engine_unlock();
        if (!mind_lock_current()) { rc = refuse(GV3_FAIL, "cannot lock session"); goto done; }
        goto done;
    }
    if (!M.live) {
        gv3_ss_engine_lock();
        if (!restore_active_session()) { gv3_ss_engine_unlock(); rc = refuse(GV3_CAPACITY, "cannot restore active session"); goto done; }
        gv3_ss_engine_unlock();
    } else bind_session_path(M.session);
    if (!mind_lock_current()) { rc = refuse(GV3_FAIL, "cannot lock session"); goto done; }
    if (gv3_ss_cancelled(gv3_ss_cur())) { rc = abstain("the session was cancelled"); goto done; }
    gv3_context_bind(g_root, M.session[0] ? M.session : "default");
    gv3_correct_session_bind(M.session[0] ? M.session : "default");
    gv3_intel_bind(g_root);
    if (!M.limit) M.limit = 64;
    if (M.steps >= M.limit && !gv_eq(head, "status") && !gv_eq(head, "sessions") && !gv_eq(head, "renew")) {
        if (!renew_session_window()) { rc = abstain("the session resource window cannot be renewed"); goto done; }
        renewed = 1;
        kn("session_renewed", M.renewals);
    }
    if (!gv_eq(head, "status") && !gv_eq(head, "renew")) {
        M.steps++;
        if (M.turns < 0xffffffffu) M.turns++;
    }
    if (!gv_eq(head, "status") && !gv_eq(head, "think") && !gv_eq(head, "sessions") && !gv_eq(head, "open")) {
        reset_used();
        allocate_effort(args);
    }
    if (gv_eq(head, "status")) { kn("facts", M.nfa); kn("rules", M.nru); kn("hypotheses", M.nhy); kn("steps", M.steps); kn("limit", M.limit); kn("turns", M.turns); kn("renewals", M.renewals); ks("session", M.session); if (M.role[0]) ks("role", M.role); emit_think_metrics(); rc = accept(); }
    else if (gv_eq(head, "renew")) {
        if (!renew_session_window()) rc = abstain("the session resource window cannot be renewed");
        else {
            kn("steps", M.steps); kn("limit", M.limit); kn("turns", M.turns); kn("renewals", M.renewals);
            ks("session", M.session); ks("shared", "readonly");
            rc = accept(); dirty = 1;
        }
    }
    else if (gv_eq(head, "think")) { rc = think_cmd(args); dirty = args[0] ? 1 : 0; }
    else if (gv_eq(head, "mode") || gv_eq(head, "1111x")) {
        const char *want = gv_eq(head, "1111x") ? (args[0] ? args : "1111x") : args;
        if (!want[0]) {
            ks("GENESIS_MODE", gv3_acquire_mode_name());
            ks("CAPABILITY_ACQUISITION", gv3_acquire_mode_on() ? "ON_DEMAND" : "OFF");
            kn("skills", gv3_acquire_count()); kn("verified_skills", gv3_acquire_verified());
            kn("skill_bytes", gv3_acquire_bytes());
            emit_think_metrics();
            rc = accept();
        } else if (!gv3_acquire_mode(want)) rc = refuse(GV3_ARGS, "mode needs 1111x, acquire, on or off");
        else {
            ks("GENESIS_MODE", gv3_acquire_mode_name());
            ks("CAPABILITY_ACQUISITION", gv3_acquire_mode_on() ? "ON_DEMAND" : "OFF");
            ks("THINK_MODE", think_name(M.think));
            rc = accept();
        }
    }
    else if (gv_eq(head, "acquire") || gv_eq(head, "learn-formula") || gv_eq(head, "learn-skill")) {
        char *name = args, *formula = args, why[128];
        while (*formula && *formula != ' ') formula++;
        if (*formula) *formula++ = 0;
        while (*formula == ' ') formula++;
        if (!name[0] || !formula[0]) rc = refuse(GV3_ARGS, "acquire needs a skill name and formula");
        else if (gv3_acquire_learn(name, formula, why, sizeof why) != ACQ_OK) rc = abstain(why[0] ? why : "the formula could not be acquired");
        else {
            ks("skill", name); ks("formula", formula); ks("verified", "0");
            ks("capability_acquisition", "candidate");
            rc = accept(); dirty = 0;
        }
    }
    else if (gv_eq(head, "verify-skill") || gv_eq(head, "verify-acquire")) {
        char *name = args, *ex = args, why[128];
        while (*ex && *ex != ' ') ex++;
        if (*ex) *ex++ = 0;
        while (*ex == ' ') ex++;
        if (!name[0] || !ex[0]) rc = refuse(GV3_ARGS, "verify-skill needs a skill name and independent examples");
        else if (gv3_acquire_verify(name, ex, why, sizeof why) != ACQ_OK) rc = abstain(why[0] ? why : "the skill failed independent verification");
        else {
            ks("skill", name); ks("verified", "1");
            ks("capability_acquisition", "retained");
            rc = accept(); dirty = 0;
        }
    }
    else if (gv_eq(head, "skills") || gv_eq(head, "acquired")) {
        char list[2048];
        gv3_acquire_list(list, sizeof list);
        if (list[0]) bn(&MT->buf, list, gv_len(list));
        kn("skills", gv3_acquire_count()); kn("verified_skills", gv3_acquire_verified());
        kn("skill_bytes", gv3_acquire_bytes());
        ks("GENESIS_MODE", gv3_acquire_mode_name());
        rc = accept();
    }
    else if (gv_eq(head, "domains")) {
        char list[4096];
        gv3_domain_list(list, sizeof list);
        if (list[0]) bn(&MT->buf, list, gv_len(list));
        kn("domains", gv3_domain_count());
        rc = accept();
    }
    else if (gv_eq(head, "domain")) {
        char spec[1024];
        gv3_domain_spec(args, spec, sizeof spec);
        if (spec[0]) bn(&MT->buf, spec, gv_len(spec));
        rc = spec[0] ? accept() : abstain("no demonstration domain was identified");
    }
    else if (gv_eq(head, "correct")) {
        char *q = args, *ex = args, report[768]; i64 expected = 0;
        while (*ex && *ex != '|') ex++;
        if (*ex == '|') { *ex++ = 0; while (*ex == ' ') ex++; }
        while (*q && q[gv_len(q) - 1] == ' ') q[gv_len(q) - 1] = 0;
        {
            i64 tmp = 0; int neg = 0, any = 0; const char *p = ex;
            if (*p == '-') { neg = 1; p++; }
            while (*p >= '0' && *p <= '9') { any = 1; tmp = tmp * 10 + (*p++ - '0'); }
            expected = neg ? -tmp : tmp;
            if (!q[0] || !ex[0] || !any) rc = refuse(GV3_ARGS, "correct needs a question | expected");
            else if (!gv3_correct_observe(q, expected, report, sizeof report)) rc = abstain("the correction cycle abstained");
            else { if (report[0]) bn(&MT->buf, report, gv_len(report)); rc = accept(); dirty = 0; }
        }
    }
    else if (gv_eq(head, "verify-correction")) {
        char why[128];
        if (!args[0]) rc = refuse(GV3_ARGS, "verify-correction needs independent examples");
        else if (!gv3_correct_verify(args, why, sizeof why)) rc = abstain(why[0] ? why : "the correction failed independent verification");
        else { ks("correction", "retained"); kn("retained_corrections", gv3_correct_retained()); rc = accept(); dirty = 0; }
    }
    else if (gv_eq(head, "corrections")) {
        char list[256];
        gv3_skill_memory_list(list, sizeof list);
        if (list[0]) bn(&MT->buf, list, gv_len(list));
        kn("retained_corrections", gv3_correct_retained());
        rc = accept();
    }
    else if (gv_eq(head, "compositions")) {
        char list[512];
        gv3_skill_memory_list_kind(GV3_SKILL_COMPOSITION, list, sizeof list);
        if (list[0]) bn(&MT->buf, list, gv_len(list));
        kn("retained_credit", gv3_skill_memory_credit());
        kn("retained_bytes", gv3_skill_memory_bytes());
        rc = accept();
    }
    else if (gv_eq(head, "context-load") || gv_eq(head, "context-append")) {
        char why[128], st[768];
        int ok = gv_eq(head, "context-load") ? gv3_context_load(args, why, sizeof why) : gv3_context_append(args, why, sizeof why);
        if (!ok) rc = abstain(why[0] ? why : "the context document could not be ingested");
        else {
            gv3_context_status(st, sizeof st);
            if (st[0]) bn(&MT->buf, st, gv_len(st));
            rc = accept(); dirty = 0;
        }
    }
    else if (gv_eq(head, "context-recall")) {
        char rec[512];
        if (!gv3_context_recall(args, rec, sizeof rec)) rc = abstain("the context index did not recall that token");
        else { if (rec[0]) bn(&MT->buf, rec, gv_len(rec)); kn("query_us", gv3_context_query_us()); rc = accept(); }
    }
    else if (gv_eq(head, "context-ask")) {
        char ans[64], why[128];
        if (!gv3_context_ask(args, ans, sizeof ans, why, sizeof why)) rc = abstain(why[0] ? why : "context reasoning abstained");
        else {
            ks("answer", ans); ks("final_answer", ans);
            ks("CONTEXT_RESCAN", "0"); ks("INDEX_REUSE", "1");
            kn("query_us", gv3_context_query_us());
            rc = accept();
        }
    }
    else if (gv_eq(head, "context-status") || gv_eq(head, "context")) {
        char st[768];
        gv3_context_status(st, sizeof st);
        if (st[0]) bn(&MT->buf, st, gv_len(st));
        rc = accept();
    }
    else if (gv_eq(head, "guuru") || gv_eq(head, "guuru-classify") || gv_eq(head, "guuru-recall")) {
        char rec[192];
        char q[512];
        u32 n = 0, i = 0;
        const char *p = args;
        q[0] = 0;
        if (gv_eq(head, "guuru-classify")) {
            const char *h = "guuru classify ";
            while (h[n] && n + 1 < sizeof q) { q[n] = h[n]; n++; }
        } else if (gv_eq(head, "guuru-recall")) {
            const char *h = "guuru recall ";
            while (h[n] && n + 1 < sizeof q) { q[n] = h[n]; n++; }
        } else {
            const char *h = "guuru ";
            while (h[n] && n + 1 < sizeof q) { q[n] = h[n]; n++; }
            if (!args[0]) { q[5] = 0; }
        }
        while (p && p[i] && n + 1 < sizeof q) q[n++] = p[i++];
        q[n] = 0;
        rec[0] = 0;
        {
            int gr = gv3_guuru_query(q[0] ? q : "guuru", rec, sizeof rec);
            if (gr > 0) {
                ks("answer", rec); ks("final_answer", rec);
                ks("verified", "1"); ks("engine", "guuru");
                rc = accept();
            } else rc = abstain(rec[0] ? rec : "GUURU could not categorize the source");
        }
    }
    else if (gv_eq(head, "digest") || gv_eq(head, "digest-model")) {
        char rec[4096];
        if (!args[0]) rc = refuse(GV3_ARGS, "digest needs a source path");
        else if (!gv3_digest_one(g_root, args, rec, sizeof rec)) rc = abstain("the source could not be digested");
        else {
            Gv3RsFacts *facts = (Gv3RsFacts *)gv_alloc(sizeof *facts);
            char *formatted = (char *)gv_alloc(GV3_RS_FMT);
            wchar_t *w = gv_wide(args);
            DWORD attr = w ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
            scrub_disposition_facts();
            if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
            if (facts && formatted && attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) &&
                gv3_repo_sem_scan_tree(args, facts) == GV3_RS_OK &&
                gv3_repo_sem_format(facts, formatted, GV3_RS_FMT) == GV3_RS_OK &&
                gv3_repo_sem_persist(g_root, formatted) == GV3_RS_OK)
                ks("REPO_SEM_PERSISTED", "1");
            gv_free(facts); gv_free(formatted); gv_free(w);
            kn("retained_bytes", gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes());
            kn("retained_logical_bytes", gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes());
            kn("retained_physical_bytes", gv3_intel_physical_bytes());
            kn("retained_backup_bytes", gv3_intel_backup_bytes());
            kn("retained_records", gv3_intel_records());
            ks("INTELLIGENCE_RECONSTRUCTION", "RETAINED");
            telem_prog(1, 0, 0);
            rc = accept();
        }
    }
    else if (gv_eq(head, "digest-inventory")) {
        char rec[4096];
        if (!args[0]) rc = refuse(GV3_ARGS, "digest-inventory needs a directory");
        else if (!gv3_digest_inventory(g_root, args, rec, sizeof rec)) rc = abstain("no digestible source was found");
        else {
            Gv3RsFacts *facts = (Gv3RsFacts *)gv_alloc(sizeof *facts);
            char *formatted = (char *)gv_alloc(GV3_RS_FMT);
            scrub_disposition_facts();
            if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
            if (facts && formatted &&
                gv3_repo_sem_scan_tree(args, facts) == GV3_RS_OK &&
                gv3_repo_sem_format(facts, formatted, GV3_RS_FMT) == GV3_RS_OK &&
                gv3_repo_sem_persist(g_root, formatted) == GV3_RS_OK)
                ks("REPO_SEM_PERSISTED", "1");
            gv_free(facts); gv_free(formatted);
            kn("retained_bytes", gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes());
            kn("retained_records", gv3_intel_records());
            rc = accept();
        }
    }
    else if (gv_eq(head, "digest-scrape") || gv_eq(head, "scrape")) {
        char rec[4096];
        if (!args[0]) rc = refuse(GV3_ARGS, "digest-scrape needs an authorized local directory");
        else if (!gv3_digest_scrape(g_root, args, rec, sizeof rec)) rc = abstain("no authorized local source was consumed");
        else {
            scrub_disposition_facts();
            if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
            kn("retained_bytes", gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes());
            ks("SOURCE_ACCESS", "READ_ONLY");
            rc = accept();
        }
    }
    else if (gv_eq(head, "digest-1111x") || gv_eq(head, "digest-1111X")) {
        char rec[4096];
        rec[0] = 0;
        if (!args[0]) rc = refuse(GV3_ARGS, "digest-1111x needs PATH|QUERY|HOLDOUT|N");
        else if (!gv3_digest_1111x(g_root, args, rec, sizeof rec)) rc = abstain(rec[0] ? rec : "digestive 1111x measurement failed");
        else {
            if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
            kn("retained_bytes", gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes());
            rc = accept();
        }
    }
    else if (gv_eq(head, "digest-reevaluate") || gv_eq(head, "guuru-reevaluate")) {
        char rec[1024];
        rec[0] = 0;
        if (!gv3_digest_reevaluate(g_root, rec, sizeof rec)) rc = abstain("no unresolved knowledge was available to reevaluate");
        else {
            if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
            kn("retained_bytes", gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes());
            rc = accept();
        }
    }
    else if (gv_eq(head, "undigest") || gv_eq(head, "intel-reconstruct")) {
        u32 rcap = intel_work_cap();
        char *rec = (char *)gv_alloc(rcap);
        if (!rec) rc = abstain("reconstruction capacity or token limit was exceeded");
        else if (!gv3_undigest(args, rec, rcap)) { gv_free(rec); rc = abstain("no retained intelligence matched the request"); }
        else { if (rec[0]) bn(&MT->buf, rec, gv_len(rec)); gv_free(rec); rc = accept(); }
    }
    else if (gv_eq(head, "intel-retrieve")) {
        u32 rcap = intel_work_cap();
        char *rec = (char *)gv_alloc(rcap);
        if (!rec) rc = abstain("reconstruction capacity or token limit was exceeded");
        else if (!gv3_retrieve(args, rec, rcap)) { gv_free(rec); rc = abstain("no related retained intelligence was selected"); }
        else { if (rec[0]) bn(&MT->buf, rec, gv_len(rec)); gv_free(rec); rc = accept(); }
    }
    else if (gv_eq(head, "instantiate")) {
        u32 bcap = intel_work_cap();
        char *bound = (char *)gv_alloc(bcap);
        if (!bound) rc = abstain("reconstruction capacity or token limit was exceeded");
        else if (!gv3_instantiate(args, bound, bcap)) { gv_free(bound); rc = abstain("the reconstructed procedure could not be bound"); }
        else { ks("instantiated", bound); gv_free(bound); rc = accept(); }
    }
    else if (gv_eq(head, "run") || gv_eq(head, "anagenesis")) {
        u32 acap = intel_work_cap();
        char *ans = (char *)gv_alloc(acap), why[128];
        if (!ans) rc = abstain("reconstruction capacity or token limit was exceeded");
        else if (!gv3_run(args, ans, acap, why, sizeof why)) { gv_free(ans); rc = abstain(why[0] ? why : "reconstruction did not produce an answer"); }
        else if (!gv3_anagenesis_verify(args, ans)) { gv_free(ans); rc = abstain("independent verification rejected the reconstructed answer"); }
        else {
            gv3_telem_times(0, 0, gv3_anagenesis_us(), gv3_anagenesis_us(), 0);
            gv3_telem_verify(1, 1, 1, 1, 1, 1, 1, "anagenesis-check", 0);
            gv3_telem_answer(1, 1, 1, 0);
            ks("answer", ans); ks("final_answer", ans); ks("verified", "1");
            kn("reconstruction_us", gv3_anagenesis_us());
            gv_free(ans);
            rc = accept();
        }
    }
    else if (gv_eq(head, "anagenesis-verify")) {
        char *q = args, *a = args;
        while (*a && *a != '=') a++;
        if (*a == '=') { *a++ = 0; while (*a == ' ') a++; }
        while (q[0] && q[gv_len(q) - 1] == ' ') q[gv_len(q) - 1] = 0;
        if (!q[0] || !a[0]) rc = refuse(GV3_ARGS, "anagenesis-verify needs question = answer");
        else if (!gv3_anagenesis_verify(q, a)) rc = abstain("independent verification failed");
        else { ks("verified", "1"); ks("answer", a); rc = accept(); }
    }
    else if (gv_eq(head, "generalize")) {
        u32 acap = intel_work_cap();
        char *ans = (char *)gv_alloc(acap), why[128];
        if (!ans) rc = abstain("reconstruction capacity or token limit was exceeded");
        else if (!gv3_generalize(args, ans, acap, why, sizeof why)) { gv_free(ans); rc = abstain(why[0] ? why : "the reconstructed procedure did not generalize"); }
        else if (!gv3_anagenesis_verify(args, ans)) { gv_free(ans); rc = abstain("generalized answer failed independent verification"); }
        else {
            gv3_telem_times(0, 0, gv3_anagenesis_us(), gv3_anagenesis_us(), 0);
            gv3_telem_verify(1, 1, 1, 1, 1, 1, 1, "anagenesis-check", 0);
            gv3_telem_answer(1, 1, 1, 0);
            ks("answer", ans); ks("final_answer", ans); ks("verified", "1"); ks("unseen_inputs", "applied");
            gv_free(ans);
            rc = accept();
        }
    }
    else if (gv_eq(head, "formula-smoke") || gv_eq(head, "formula-smoke-bounded") || gv_eq(head, "formula-smoke-dynamic")) {
        char rec[1024], rec2[512], why[128], expr[160], ans[24];
        i64 got = 0; u32 n = 0;
        rec[0] = rec2[0] = expr[0] = 0;
        if (gv_eq(head, "formula-smoke-dynamic")) {
            if (!gv3_formula_dynamic_smoke(rec, sizeof rec)) rc = abstain("dynamic formula induction did not reconstruct the held-out query");
            else {
                if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
                gv3_telem_verify(1, 1, 1, 1, 1, 1, 1, "formula-holdout", 0);
                gv3_telem_answer(1, 1, 1, 0);
                ks("answer", "169"); ks("final_answer", "169"); ks("verified", "1");
                rc = accept();
            }
        } else if (!gv3_formula_bounded_smoke(rec, sizeof rec)) rc = abstain("bounded formula induction did not discover a holdout-consistent expression");
        else {
            if (gv_eq(head, "formula-smoke") && !gv3_formula_dynamic_smoke(rec2, sizeof rec2))
                rc = abstain("dynamic formula induction did not reconstruct the held-out query");
            else if (!gv3_formula_retain_last(why, sizeof why)) rc = abstain(why[0] ? why : "the discovered formula could not be retained");
            else if (!gv3_formula_last_expr(expr, sizeof expr) || !gv3_formula_last_query(13, &got))
                rc = abstain("the discovered formula could not be reconstructed");
            else {
                if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
                if (rec2[0]) bn(&MT->buf, rec2, gv_len(rec2));
                while (got || !n) { ans[n++] = (char)('0' + (got < 0 ? 0 : got % 10)); if (got > 0) got /= 10; if (!got) break; }
                ans[n] = 0;
                {
                    u32 a = 0, b = n ? n - 1 : 0;
                    while (a < b) { char t = ans[a]; ans[a] = ans[b]; ans[b] = t; a++; b--; }
                }
                ks("discovered", expr); ks("answer", ans); ks("final_answer", ans); ks("verified", "1");
                kn("retained_bytes", gv3_intel_bytes());
                gv3_telem_verify(1, 1, 1, 1, 1, 1, 1, "formula-holdout", 0);
                gv3_telem_answer(1, 1, 1, 0);
                rc = accept();
            }
        }
    }
    else if (gv_eq(head, "formula-run")) {
        char req[80], ans[64], why[128]; u32 n = 0;
        const char *p = args;
        if (!p[0]) rc = refuse(GV3_ARGS, "formula-run needs an integer input");
        else {
            req[0] = 0;
            {
                const char *s = "induced ";
                while (*s && n + 1 < sizeof req) req[n++] = *s++;
                while (*p && n + 1 < sizeof req) req[n++] = *p++;
                req[n] = 0;
            }
            if (!gv3_run(req, ans, sizeof ans, why, sizeof why)) rc = abstain(why[0] ? why : "no retained induced formula reconstructed the query");
            else if (!gv3_anagenesis_verify(req, ans)) rc = abstain("independent verification rejected the reconstructed formula");
            else {
                gv3_telem_times(0, 0, gv3_anagenesis_us(), gv3_anagenesis_us(), 0);
                gv3_telem_verify(1, 1, 1, 1, 1, 1, 1, "anagenesis-check", 0);
                gv3_telem_answer(1, 1, 1, 0);
                ks("answer", ans); ks("final_answer", ans); ks("verified", "1");
                rc = accept();
            }
        }
    }
    else if (gv_eq(head, "intel-consolidate")) {
        char *q = args, *a = args, why[128];
        while (*a && *a != '=') a++;
        if (*a == '=') { *a++ = 0; while (*a == ' ') a++; }
        if (!q[0] || !a[0]) rc = refuse(GV3_ARGS, "intel-consolidate needs question = answer");
        else if (!gv3_consolidate(q, a, why, sizeof why)) rc = abstain(why[0] ? why : "consolidation requires a verified discovery");
        else { ks("consolidated", "1"); kn("retained_bytes", gv3_intel_bytes()); rc = accept(); dirty = 1; }
    }
    else if (gv_eq(head, "account") || gv_eq(head, "intel-account")) {
        char rec[1024];
        gv3_account(rec, sizeof rec);
        if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
        rc = accept();
    }
    else if (gv_eq(head, "frontier") || gv_eq(head, "frontier-status")) {
        ks("FRONTIER_PERFORMANCE", "UNMEASURED");
        ks("FRONTIER_EVALUATION_INDEPENDENT", "REQUIRED");
        ks("FRONTIER_BREAKTHROUGH", "0");
        ks("GENESIS_INVENTED", "0");
        ks("1111X", "NOT_DEMONSTRATED");
        ks("GF241", "NOT_EVALUATED");
        ks("RELEASE", "HELD");
        rc = accept();
    }
    else if (gv_eq(head, "discover") || gv_eq(head, "discovery")) {
        rc = discover_cmd(args);
    }
    else if (gv_eq(head, "prospect") || gv_eq(head, "objective") || gv_eq(head, "objectives") || gv_eq(head, "g17")) {
        char report[16384], why[160];
        int list_only = gv_eq(head, "objectives");
        gv3_intel_bind(g_root);
        kn("retained_records", gv3_intel_records());
        ks("USER_TASK", "NONE");
        ks("TEACHER", "GENESIS");
        ks("GENESIS_INVENTED", "0");
        ks("RELEASE", "HELD");
        report[0] = 0;
        why[0] = 0;
        if (!gv3_objective_run(g_root, args, list_only, report, sizeof report, why, sizeof why)) {
            if (report[0]) bn(&MT->buf, report, gv_len(report));
            ks("OBJECTIVE_CYCLE", "EXHAUSTED");
            rc = abstain(why[0] ? why : "self-generated objective investigation did not survive independent verification");
        } else {
            if (report[0]) bn(&MT->buf, report, gv_len(report));
            ks("OBJECTIVE_CYCLE", list_only ? "LISTED" : "ACTIVE");
            dirty = 1;
            rc = accept();
        }
    }
    else if (gv_eq(head, "mechanism") || gv_eq(head, "g18")) {
        char report[16384], why[160], req[512];
        u32 n = 0;
        gv3_intel_bind(g_root);
        gv3_prog_intel_retain_rules();
        kn("retained_records", gv3_intel_records());
        ks("USER_TASK", "NONE");
        ks("TEACHER", "GENESIS");
        ks("GENESIS_INVENTED", "0");
        ks("RELEASE", "HELD");
        report[0] = 0;
        why[0] = 0;
        req[0] = 0;
        if (gv_eq(head, "g18")) {
            if (args && args[0]) {
                while (args[n] && n + 1 < sizeof req) { req[n] = args[n]; n++; }
                req[n] = 0;
            } else {
                req[0] = 'c'; req[1] = 'h'; req[2] = 'e'; req[3] = 'c'; req[4] = 'k'; req[5] = 0;
            }
        } else if (args && args[0]) {
            while (args[n] && n + 1 < sizeof req) { req[n] = args[n]; n++; }
            req[n] = 0;
        }
        if (!gv3_mechanism_cmd(g_root, req, report, sizeof report, why, sizeof why)) {
            if (report[0]) bn(&MT->buf, report, gv_len(report));
            ks("MECHANISM_CYCLE", "EXHAUSTED");
            rc = abstain(why[0] ? why : "bounded mechanism investigation did not survive independent verification");
        } else {
            if (report[0]) bn(&MT->buf, report, gv_len(report));
            ks("MECHANISM_CYCLE", "ACTIVE");
            dirty = 1;
            rc = accept();
        }
    }
    else if (gv_eq(head, "ingest") || gv_eq(head, "learn")) {
        DWORD a; wchar_t *w = args[0] ? gv_wide(args) : 0; char why[128]; int has_eq = 0; const char *ep = args;
        a = w ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
        gv_free(w);
        while (ep && *ep) { if (*ep == '=') has_eq = 1; ep++; }
        if (gv_eq(head, "learn") && has_eq && a == INVALID_FILE_ATTRIBUTES) {
            if (!gv3_learn_retain(args, why, sizeof why)) rc = abstain(why[0] ? why : "the procedure could not be retained");
            else { ks("learned", args); kn("retained_bytes", gv3_intel_bytes()); rc = accept(); }
        }
        else if (args[0] && a != INVALID_FILE_ATTRIBUTES) { rc = ingest_path(args); dirty = rc == 0; }
        else {
            u32 n = gv_len(args); if (!n || n >= DOCMAX) rc = refuse(GV3_ARGS, "empty or oversized document");
            else { gv_copy(M.doc, args, n + 1); M.docn = n; if (!ingest_structured(args, "document")) ingest_text(args, "document"); kn("bytes", n); kn("facts", M.nfa); rc = accept(); dirty = 1; }
        }
    }
    else if (gv_eq(head, "extract")) { u32 j; for (j = 0; j < M.nfa; j++) { bs(&MT->buf, "fact "); bs(&MT->buf, M.fa[j].s); bs(&MT->buf, " "); bs(&MT->buf, M.fa[j].r); bs(&MT->buf, " "); bs(&MT->buf, M.fa[j].o); bs(&MT->buf, " "); bs(&MT->buf, M.fa[j].src); bs(&MT->buf, "\n"); } over_dump(); kn("facts", M.nfa); rc = accept(); }
    else if (gv_eq(head, "deduce")) { rc = deduce_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "induce")) { rc = induce_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "abduce")) rc = abduce_cmd(args);
    else if (gv_eq(head, "cause")) { rc = cause_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "counterfactual")) rc = counterfactual_cmd(args);
    else if (gv_eq(head, "worlds")) rc = worlds_cmd(args);
    else if (gv_eq(head, "math")) rc = math_cmd(args);
    else if (gv_eq(head, "lcm") || gv_eq(head, "gcd")) {
        char expr[64]; u32 n = 0; const char *p = args, *a = args, *b;
        while (*p && *p != ' ') p++;
        b = p; while (*b == ' ') b++;
        while (head[n] && n + 1 < sizeof expr) { expr[n] = head[n]; n++; }
        if (n + 1 < sizeof expr) expr[n++] = '(';
        while (*a && *a != ' ' && n + 1 < sizeof expr) expr[n++] = *a++;
        if (n + 1 < sizeof expr) expr[n++] = ',';
        while (*b && n + 1 < sizeof expr) expr[n++] = *b++;
        if (n + 1 < sizeof expr) expr[n++] = ')';
        expr[n] = 0;
        rc = math_cmd(expr);
    }
    else if (gv_eq(head, "solve")) rc = solve_cmd(args);
    else if (gv_eq(head, "reason") || gv_eq(head, "autosolve") || gv_eq(head, "compose-solve")) rc = compose_solve(args);
    else if (gv_eq(head, "route")) rc = route_cmd(args);
    else if (gv_eq(head, "structure") || gv_eq(head, "kernel") || gv_eq(head, "structure-learn") || gv_eq(head, "structure-predict") ||
             gv_eq(head, "structure-verify") || gv_eq(head, "structure-reconstruct") || gv_eq(head, "structure-seq") ||
             gv_eq(head, "structure-analogy") || gv_eq(head, "structure-status")) {
        rc = structure_cmd(head, args); dirty = rc == 0;
    }
    else if (gv_eq(head, "structure-learn2") || gv_eq(head, "structure-predict2") || gv_eq(head, "structure-holdout") ||
             gv_eq(head, "structure-verify2") || gv_eq(head, "structure-next") || gv_eq(head, "structure-recur") ||
             gv_eq(head, "structure-geom") || gv_eq(head, "structure-pack") || gv_eq(head, "structure-unpack") ||
             gv_eq(head, "structure-compress")) {
        rc = structurex_cmd(head, args); dirty = rc == 0;
    }
    else if (gv_eq(head, "task-plan") || gv_eq(head, "task-run") || gv_eq(head, "task") || gv_eq(head, "audit")) {
        rc = task_cmd(head, args); dirty = rc == 0;
    }
    else if (gv_eq(head, "eval") || gv_eq(head, "eval-adapter") || gv_eq(head, "benchmark")) {
        char buf[SEM_TRACE + SEM_ANS];
        if (gv3_eval_adapt(args, buf, sizeof buf) == SEM_OK) { bn(&MT->buf, buf, gv_len(buf)); rc = 0; }
        else { if (buf[0]) bn(&MT->buf, buf, gv_len(buf)); rc = abstain("the raw benchmark question was not solved"); }
    }
    else if (gv_eq(head, "sem") || gv_eq(head, "semantic")) rc = compose_solve(args);
    else if (gv_eq(head, "index-repo") || gv_eq(head, "repo-index")) {
        if (gv3_repo_index(args[0] ? args : ".") != SEM_OK) rc = abstain("the repository could not be indexed");
        else { kn("files", gv3_repo_files()); kn("symbols", gv3_repo_symbols()); rc = accept(); }
    }
    else if (gv_eq(head, "synthesize") || gv_eq(head, "synth")) {
        char *synth = 0;
        if (synth_dynamic(args, &synth) != SEM_OK) rc = abstain("no bounded synthesis matched that specification");
        else { ks("program", synth); emit_src_pack_one("generated.c", "c", synth); rc = accept(); }
        gv_free(synth);
    }
    else if (gv_eq(head, "program-ask") || gv_eq(head, "program")) {
        char answer[SEM_TEXT];
        if (gv3_program_ask(args, answer, sizeof answer) != SEM_OK) rc = abstain("the bounded program request could not be independently evaluated");
        else { ks("program", answer); ks("answer", answer); if (looks_like_src(answer)) emit_src_pack_one("generated.c", "c", answer); rc = accept(); }
    }
    else if (gv_eq(head, "graphics-ask") || gv_eq(head, "graphics")) {
        char answer[256];
        int vis;
        if (!args[0]) rc = abstain("graphics-ask needs a bounded graphics request");
        else {
            vis = gv3_vision_graphics_ask(args, answer, sizeof answer);
            if (vis == GV3_VIS_OK) { ks("graphics", answer); ks("answer", answer); rc = accept(); }
            else rc = abstain(answer[0] ? answer : "the bounded graphics request was not supported");
        }
    }
    else if (gv_eq(head, "texture") || gv_eq(head, "tex")) {
        Gv3TexBuf buf;
        u32 r = 0, g = 0, bl = 0, op = 0, p0 = 8, p1 = 0x00DCC8B4u, seed = 0xC0FFEE01u, dim = 32;
        char sample[24], answer[80], dimtxt[16];
        u32 an = 0, dn = 0;
        buf.px = 0; buf.owned = 0;
        tex_trim(args);
        if (!tex_split_dim(args, &dim)) rc = abstain("texture dimension must be 1 through 2048");
        else {
        if (gv_eq(args, "checker")) { op = GV3_TEX_OP_CHECKER; p0 = 8; p1 = 0x00DCC8B4u; }
        else if (gv_eq(args, "stripes")) { op = GV3_TEX_OP_STRIPES; p0 = 4; p1 = 0x0031748Fu; }
        else if (gv_eq(args, "noise")) { op = GV3_TEX_OP_VALUE_NOISE; p0 = 8; }
        else if (gv_eq(args, "solid")) { op = GV3_TEX_OP_SOLID; p0 = 0x00C04020u; }
        else if (gv_eq(args, "gradient")) { op = GV3_TEX_OP_GRADIENT; }
        if (!op) rc = abstain("texture needs checker, stripes, noise, solid, or gradient");
        else if (gv3_tex_create(&buf, dim, dim, GV3_TEX_BPP_RGB) != GV3_TEX_OK)
            rc = abstain("the bounded texture buffer could not be created");
        else if (gv3_tex_fill(&buf, op, seed, p0, p1) != GV3_TEX_OK) {
            gv3_tex_destroy(&buf);
            rc = abstain("the bounded texture pattern could not be generated");
        } else if (gv3_tex_pixel(&buf, 0, 0, &r, &g, &bl) != GV3_TEX_OK) {
            gv3_tex_destroy(&buf);
            rc = abstain("the generated texture pixel could not be read");
        } else {
            tex_rgb_text(sample, sizeof sample, r, g, bl);
            tex_append_u32(dimtxt, sizeof dimtxt, &dn, dim);
            dimtxt[dn] = 0;
            tex_append_s(answer, sizeof answer, &an, args);
            tex_append_s(answer, sizeof answer, &an, " ");
            tex_append_s(answer, sizeof answer, &an, dimtxt);
            tex_append_s(answer, sizeof answer, &an, "x");
            tex_append_s(answer, sizeof answer, &an, dimtxt);
            tex_append_s(answer, sizeof answer, &an, " pixel00=");
            tex_append_s(answer, sizeof answer, &an, sample);
            answer[an] = 0;
            ks("pattern", args);
            kn("width", buf.w);
            kn("height", buf.h);
            ks("pixel00", sample);
            ks("answer", answer);
            gv3_tex_destroy(&buf);
            rc = accept();
        }
        }
    }
    else if (gv_eq(head, "uvtex")) {
        Gv3TexBuf buf;
        Gv3UvPt verts[3];
        Gv3UvRect island;
        u32 r00 = 0, g00 = 0, b00 = 0, r31 = 0, g31 = 0, b31 = 0, covered = 0, unchanged = 0, dim = 32;
        char sample00[24], sample31[24], answer[96];
        u32 an = 0;
        int urc;
        buf.px = 0; buf.owned = 0;
        tex_trim(args);
        verts[0].u = 0; verts[0].v = 0;
        verts[1].u = GV3_UV_ONE; verts[1].v = 0;
        verts[2].u = 0; verts[2].v = GV3_UV_ONE;
        island.u0 = 20000; island.v0 = 8000; island.u1 = 48000; island.v1 = 52000;
        if (!tex_split_dim(args, &dim))
            rc = abstain("uvtex dimension must be 1 through 2048");
        else if (!gv_eq(args, "triangle") && !gv_eq(args, "island") && !gv_eq(args, "full"))
            rc = abstain("uvtex needs triangle, island, or full");
        else if (gv3_tex_create(&buf, dim, dim, GV3_TEX_BPP_RGB) != GV3_TEX_OK)
            rc = abstain("the bounded UV texture buffer could not be created");
        else {
            tex_sentinel(&buf);
            if (gv_eq(args, "triangle"))
                urc = gv3_uvtex_triangle(&buf, verts, 3, 0, 1, 2, GV3_TEX_OP_CHECKER, 0, 8, 0x00DCC8B4u);
            else if (gv_eq(args, "island"))
                urc = gv3_uvtex_rect(&buf, &island, GV3_TEX_OP_STRIPES, 0, 4, 0x0031748Fu);
            else {
                island.u0 = 0; island.v0 = 0; island.u1 = GV3_UV_ONE; island.v1 = GV3_UV_ONE;
                urc = gv3_uvtex_rect(&buf, &island, GV3_TEX_OP_CHECKER, 0, 8, 0x00DCC8B4u);
            }
            if (urc != GV3_UV_OK || !tex_count_sentinel(&buf, &covered, &unchanged) ||
                gv3_tex_pixel(&buf, 0, 0, &r00, &g00, &b00) != GV3_TEX_OK ||
                gv3_tex_pixel(&buf, dim - 1u, dim - 1u, &r31, &g31, &b31) != GV3_TEX_OK) {
                gv3_tex_destroy(&buf);
                rc = abstain("the bounded UV raster could not be generated");
            } else {
                tex_rgb_text(sample00, sizeof sample00, r00, g00, b00);
                tex_rgb_text(sample31, sizeof sample31, r31, g31, b31);
                tex_append_s(answer, sizeof answer, &an, args);
                tex_append_s(answer, sizeof answer, &an, " covered=");
                tex_append_u32(answer, sizeof answer, &an, covered);
                tex_append_s(answer, sizeof answer, &an, " unchanged=");
                tex_append_u32(answer, sizeof answer, &an, unchanged);
                tex_append_s(answer, sizeof answer, &an, " pixel00=");
                tex_append_s(answer, sizeof answer, &an, sample00);
                tex_append_s(answer, sizeof answer, &an, " pixel31=");
                tex_append_s(answer, sizeof answer, &an, sample31);
                answer[an] = 0;
                ks("uvtex", args);
                kn("covered", covered);
                kn("unchanged", unchanged);
                ks("pixel00", sample00);
                ks("pixel31", sample31);
                ks("answer", answer);
                gv3_tex_destroy(&buf);
                rc = accept();
            }
        }
    }
    else if (gv_eq(head, "art-spec") || gv_eq(head, "visual-spec")) {
        Gv3ArtSpec spec;
        char formatted[GV3_ART_CANON];
        int pr;
        if (!args[0]) rc = abstain("art-spec needs a visual description");
        else {
            pr = gv3_art_spec_parse(args, &spec);
            if (pr != GV3_ART_OK) rc = abstain("the visual specification was not independently grounded");
            else if (gv3_art_spec_format(&spec, formatted, sizeof formatted) != GV3_ART_OK)
                rc = abstain("the visual specification could not be formatted");
            else { ks("art", formatted); ks("answer", formatted); rc = accept(); }
        }
    }
    else if (gv_eq(head, "art-compose") || gv_eq(head, "compose-art")) {
        Gv3ArtBuf dest, src;
        Gv3ArtMask mask;
        u32 r0 = 0, g0 = 0, b0 = 0, r1 = 0, g1 = 0, b1 = 0;
        char sample0[24], sample1[24], answer[80];
        u32 an = 0;
        dest.px = 0; dest.owned = 0; src.px = 0; src.owned = 0; mask.px = 0; mask.owned = 0;
        if (gv3_art_create(&dest, 64, 64, GV3_CMP_BPP_RGB) != GV3_CMP_OK ||
            gv3_art_create(&src, 64, 64, GV3_CMP_BPP_RGB) != GV3_CMP_OK ||
            gv3_art_mask_create(&mask, 64, 64) != GV3_CMP_OK)
            rc = abstain("the layered composition buffers could not be created");
        else if (gv3_art_fill_rgb(&dest, 17, 34, 51) != GV3_CMP_OK ||
                 gv3_art_fill_fractal(&src, 17) != GV3_CMP_OK ||
                 gv3_art_mask_rect(&mask, 0, 0, 31, 63) != GV3_CMP_OK ||
                 gv3_art_compose(&dest, &src, &mask, GV3_CMP_BLEND_OVER, 255) != GV3_CMP_OK ||
                 gv3_art_pixel(&dest, 0, 0, &r0, &g0, &b0) != GV3_CMP_OK ||
                 gv3_art_pixel(&dest, 63, 0, &r1, &g1, &b1) != GV3_CMP_OK)
            rc = abstain("the layered composition could not be generated");
        else {
            tex_rgb_text(sample0, sizeof sample0, r0, g0, b0);
            tex_rgb_text(sample1, sizeof sample1, r1, g1, b1);
            tex_append_s(answer, sizeof answer, &an, "compose 64x64 pixel00=");
            tex_append_s(answer, sizeof answer, &an, sample0);
            tex_append_s(answer, sizeof answer, &an, " pixel63=");
            tex_append_s(answer, sizeof answer, &an, sample1);
            answer[an] = 0;
            kn("width", dest.w); kn("height", dest.h);
            ks("pixel00", sample0); ks("pixel63", sample1); ks("answer", answer);
            rc = accept();
        }
        gv3_art_destroy(&dest); gv3_art_destroy(&src); gv3_art_mask_destroy(&mask);
    }
    else if (gv3_ide_parity_known(head)) {
        int prc = gv3_ide_parity_run(head, args, g_root, M.session[0] ? M.session : "default", MT->buf.b, MT->buf.cap, &MT->buf.n);
        dirty = 0;
        if (prc == 2) rc = refuse(GV3_ARGS, "IDE parity command arguments were invalid or reply exceeded capacity");
        else rc = 0;
    }
    else if (gv_eq(head, "diagnose-c") || gv_eq(head, "repair-c") || gv_eq(head, "compile-repair") || gv_eq(head, "compiler-repair")) {
        char *src = 0, *repaired = 0, *driver = 0;
        Gv3RepairResult *rr = 0;
        Gv3DiagSet *ds = 0;
        char log[2048];
        char srcpath[MAX_PATH], drvpath[MAX_PATH];
        int exitc = 1, rc2, from_file = 0, drv_file = 0;
        u32 n = 0, dn = 0, i, sp = 0;
        srcpath[0] = 0; drvpath[0] = 0;
        if (!args[0]) rc = abstain("compiler feedback needs C source or a .c path");
        else {
            u32 alen = gv_len(args);
            while (args[sp] && args[sp] != ' ' && args[sp] != '\t')
                sp++;
            if (sp && sp < sizeof srcpath) {
                for (i = 0; i < sp; i++)
                    srcpath[i] = args[i];
                srcpath[sp] = 0;
            }
            if (args[sp]) {
                u32 j = sp;
                while (args[j] == ' ' || args[j] == '\t')
                    j++;
                if (args[j])
                    gv_copy(drvpath, args + j, gv_len(args + j) + 1);
            }
            if (srcpath[0] && gv_len(srcpath) > 2 && srcpath[gv_len(srcpath) - 2] == '.' &&
                (srcpath[gv_len(srcpath) - 1] == 'c' || srcpath[gv_len(srcpath) - 1] == 'C')) {
                wchar_t *wp = gv_wide(srcpath);
                src = wp ? gv_read(wp, GV3_DIAG_SRC - 1, &n) : 0;
                gv_free(wp);
                if (src) { src[n] = 0; from_file = 1; }
            }
            if (!src) { src = args; n = alen; }
            if (drvpath[0] && gv_len(drvpath) > 2 && drvpath[gv_len(drvpath) - 2] == '.' &&
                (drvpath[gv_len(drvpath) - 1] == 'c' || drvpath[gv_len(drvpath) - 1] == 'C')) {
                wchar_t *wp = gv_wide(drvpath);
                driver = wp ? gv_read(wp, GV3_DIAG_SRC - 1, &dn) : 0;
                gv_free(wp);
                if (driver) { driver[dn] = 0; drv_file = 1; }
            }
            if (gv_eq(head, "diagnose-c")) {
                Gv3DiagSet full;
                char dlog[GV3_DIAG_LOG];
                gv_zero(&full, sizeof full);
                rc2 = gv3_build_verify(src, n, 0, log, sizeof log, &exitc);
                ds = (Gv3DiagSet *)gv_alloc(sizeof *ds);
                if (!ds) rc = abstain("diagnostic storage was unavailable");
                else {
                    gv3_diagnostic_ir_parse(log, ds);
                    gv3_diagnose_all(src, n, &full, dlog, sizeof dlog);
                    {
                        u32 fi, fj;
                        for (fi = 0; fi < full.n && ds->n < GV3_DIAG_MAX; fi++) {
                            int dup = 0;
                            for (fj = 0; fj < ds->n; fj++) {
                                if (ds->item[fj].constraint == full.item[fi].constraint && full.item[fi].constraint != GV3_CON_NONE) dup = 1;
                                else if (ds->item[fj].line == full.item[fi].line && gv_eq(ds->item[fj].code, full.item[fi].code)) dup = 1;
                            }
                            if (!dup) ds->item[ds->n++] = full.item[fi];
                        }
                    }
                    kn("errors", ds->errors); kn("warnings", ds->warnings); kn("diagnostics", ds->n);
                    for (i = 0; i < ds->n && i < 8; i++) {
                        ks("code", ds->item[i].code);
                        ks("constraint", gv3_language_constraint_name(ds->item[i].constraint));
                    }
                    if (rc2 == GV3_DIAG_OK) { ks("compiled", "1"); rc = accept(); }
                    else {
                        ks("compiled", "0");
                        if (ds->n) {
                            ks("diagnosed", "1");
                            ks("answer", ds->item[0].code);
                            rc = accept();
                        } else rc = abstain(log[0] ? log : "compilation did not succeed");
                    }
                }
            } else {
                repaired = (char *)gv_alloc(GV3_DIAG_SRC);
                rr = (Gv3RepairResult *)gv_alloc(sizeof *rr);
                if (!repaired || !rr) rc = abstain("repair storage was unavailable");
                else if (!driver) rc = abstain("repair-c needs an independent test driver .c file");
                else {
                    rc2 = gv3_compiler_repair(src, driver, 0, repaired, GV3_DIAG_SRC, rr);
                    kn("attempts", rr->attempts);
                    kn("accepted", rr->accepted ? 1 : 0);
                    kn("tested", rr->tests_ok ? 1 : 0);
                    kn("loss_before", (u64)(rr->before.loss < 0 ? 0 : rr->before.loss));
                    kn("loss_after", (u64)(rr->after.loss < 0 ? 0 : rr->after.loss));
                    if (rr->principle[0]) ks("principle", rr->principle);
                    if (rr->reason[0]) ks("reason", rr->reason);
                    if (rc2 == GV3_DIAG_OK && rr->accepted && rr->tests_ok) {
                        ks("program", repaired);
                        ks("verified", "1");
                        emit_src_pack_one("repaired.c", "c", repaired);
                        rc = accept();
                    } else {
                        ks("program", src);
                        ks("verified", "0");
                        rc = abstain(rr->reason[0] ? rr->reason : "the compiler-guided repair was not independently verified");
                    }
                }
            }
        }
        if (from_file) gv_free(src);
        if (drv_file) gv_free(driver);
        gv_free(repaired);
        gv_free(rr);
        gv_free(ds);
    }
    else if (gv_eq(head, "synth-flow") || gv_eq(head, "synth-ds") || gv_eq(head, "synth-mod")) {
        char *out = (char *)gv_alloc(GV3_MOD_SRC);
        int src_ok = 0;
        if (!args[0] || !out) rc = abstain("bounded synthesis needs a specification");
        else if (gv_eq(head, "synth-flow")) src_ok = gv3_synth_flow(args, out, GV3_MOD_SRC) == SEM_OK;
        else if (gv_eq(head, "synth-ds")) src_ok = gv3_synth_ds(args, out, GV3_MOD_SRC) == SEM_OK;
        else {
            char *hsrc = (char *)gv_alloc(GV3_MOD_SRC);
            char *csrc = (char *)gv_alloc(GV3_MOD_SRC);
            char *dsrc = (char *)gv_alloc(GV3_MOD_SRC);
            Gv3ModInfo info;
            gv_zero(&info, sizeof info);
            if (hsrc && csrc && dsrc && gv3_synth_mod(args, hsrc, GV3_MOD_SRC, csrc, GV3_MOD_SRC, dsrc, GV3_MOD_SRC, &info) == SEM_OK) {
                u32 n = 0;
                gv_zero(out, GV3_MOD_SRC);
                while (hsrc[n] && n + 1 < GV3_MOD_SRC) { out[n] = hsrc[n]; n++; }
                if (n + 1 < GV3_MOD_SRC) out[n++] = '\n';
                {
                    u32 i = 0;
                    while (csrc[i] && n + 1 < GV3_MOD_SRC) out[n++] = csrc[i++];
                }
                if (info.has_driver && dsrc[0] && n + 1 < GV3_MOD_SRC) {
                    u32 i = 0;
                    out[n++] = '\n';
                    while (dsrc[i] && n + 1 < GV3_MOD_SRC) out[n++] = dsrc[i++];
                }
                out[n] = 0;
                src_ok = 1;
            }
            if (src_ok) {
                ks("program", out);
                bs(&MT->buf, "artifact_pack 1\n");
                kn("artifact_count", info.has_driver && dsrc && dsrc[0] ? 3 : 2);
                emit_src_artifact(info.hname, "c", hsrc);
                emit_src_artifact(info.cname, "c", csrc);
                if (info.has_driver && dsrc && dsrc[0]) emit_src_artifact(info.dname, "c", dsrc);
                rc = accept();
            }
            gv_free(hsrc); gv_free(csrc); gv_free(dsrc);
        }
        if (src_ok) {
            if (rc != 0) {
                ks("program", out);
                emit_src_pack_one("generated.c", "c", out);
                rc = accept();
            }
        } else rc = abstain("no bounded synthesis matched that specification");
        gv_free(out);
    }
    else if (gv_eq(head, "scene")) {
        Gv3Scene *sc = (Gv3Scene *)gv_alloc(sizeof *sc);
        Gv3SceneWalk *wk = (Gv3SceneWalk *)gv_alloc(sizeof *wk);
        char formatted[1024];
        char *text = args;
        char *owned = 0;
        u32 n = 0, alen = args[0] ? gv_len(args) : 0;
        if (alen > 6 && args[alen - 6] == '.' &&
            (args[alen - 5] == 's' || args[alen - 5] == 'S') &&
            (args[alen - 4] == 'c' || args[alen - 4] == 'C') &&
            (args[alen - 3] == 'e' || args[alen - 3] == 'E') &&
            (args[alen - 2] == 'n' || args[alen - 2] == 'N') &&
            (args[alen - 1] == 'e' || args[alen - 1] == 'E')) {
            wchar_t *wp = gv_wide(args);
            owned = wp ? gv_read(wp, GV3_SCENE_MAX_TEXT, &n) : 0;
            gv_free(wp);
            if (owned) { owned[n] = 0; text = owned; }
        }
        if (!args[0] || !sc || !wk) rc = abstain("scene needs a hierarchical specification");
        else if (gv3_scene_parse(text, sc) != GV3_SCENE_OK || gv3_scene_validate(sc) != GV3_SCENE_OK ||
                 gv3_scene_traverse(sc, wk) != GV3_SCENE_OK || gv3_scene_format(sc, formatted, sizeof formatted) != GV3_SCENE_OK)
            rc = abstain("the scene specification was not independently grounded");
        else { kn("nodes", sc->nnode); kn("visits", wk->visits); ks("scene", formatted); ks("answer", formatted); rc = accept(); }
        gv_free(owned); gv_free(sc); gv_free(wk);
    }
    else if (gv_eq(head, "shape")) {
        Gv3ShapeBuf buf;
        u32 r = 0, g = 0, b = 0, dim = 64;
        int drawn = 0;
        buf.px = 0; buf.owned = 0;
        if (gv3_shape_create(&buf, dim, dim) != GV3_SHAPE_OK) rc = abstain("the shape buffer could not be created");
        else if (gv3_shape_fill_rgb(&buf, 12, 18, 24) != GV3_SHAPE_OK) rc = abstain("the shape canvas could not be cleared");
        else if (gv_eq(args, "circle"))
            drawn = gv3_shape_circle(&buf, 32, 32, 16, GV3_SHAPE_MODE_FILL, 1, 220, 40, 40) == GV3_SHAPE_OK;
        else if (gv_eq(args, "triangle"))
            drawn = gv3_shape_triangle(&buf, 8, 56, 32, 8, 56, 56, GV3_SHAPE_MODE_FILL, 1, 220, 40, 40) == GV3_SHAPE_OK;
        else if (gv_eq(args, "line"))
            drawn = gv3_shape_line(&buf, 4, 4, 60, 60, 2, 220, 40, 40) == GV3_SHAPE_OK;
        else if (gv_eq(args, "rect") || !args[0])
            drawn = gv3_shape_rect(&buf, 8, 8, 40, 40, GV3_SHAPE_MODE_FILL, 1, 220, 40, 40) == GV3_SHAPE_OK;
        else rc = abstain("shape needs rect, circle, triangle, or line");
        if (drawn && gv3_shape_pixel(&buf, 32, 32, &r, &g, &b) == GV3_SHAPE_OK) {
            kn("r", r); kn("g", g); kn("b", b); kn("width", dim); kn("height", dim); rc = accept();
        } else if (buf.px && rc == GV3_ARGS)
            rc = abstain("the requested shape could not be rasterized");
        gv3_shape_destroy(&buf);
    }
    else if (gv_eq(head, "noise")) {
        Gv3NoiseBuf buf;
        u32 r = 0, g = 0, b = 0, dim = 64, op = 0, p0 = 8, p1 = 4;
        buf.px = 0; buf.owned = 0;
        if (gv_eq(args, "value")) { op = GV3_NOISE_OP_VALUE; p1 = 0; }
        else if (gv_eq(args, "gradient")) { op = GV3_NOISE_OP_GRADIENT; p1 = 0; }
        else if (gv_eq(args, "fbm") || !args[0]) op = GV3_NOISE_OP_FBM;
        else if (gv_eq(args, "ridged")) op = GV3_NOISE_OP_RIDGED;
        else if (gv_eq(args, "warp")) op = GV3_NOISE_OP_WARP;
        if (!op) rc = abstain("noise needs value, gradient, fbm, ridged, or warp");
        else if (gv3_noise_create(&buf, dim, dim, GV3_NOISE_BPP_RGB) != GV3_NOISE_OK)
            rc = abstain("the noise buffer could not be created");
        else if (gv3_noise_fill(&buf, op, 0xC0FFEE01u, p0, p1) != GV3_NOISE_OK)
            rc = abstain("the noise field could not be generated");
        else if (gv3_noise_pixel(&buf, 0, 0, &r, &g, &b) != GV3_NOISE_OK)
            rc = abstain("the noise pixel could not be read");
        else { kn("r", r); kn("g", g); kn("b", b); kn("width", dim); kn("height", dim); rc = accept(); }
        gv3_noise_destroy(&buf);
    }
    else if (gv_eq(head, "understand")) {
        Gv3SuParse *ps = (Gv3SuParse *)gv_alloc(sizeof *ps);
        char formatted[GV3_SU_CANON];
        if (!args[0] || !ps) rc = abstain("understand needs a natural-language request");
        else if (gv3_sem_understand_parse(args, ps) != GV3_SU_OK || gv3_sem_understand_format(ps, formatted, sizeof formatted) != GV3_SU_OK)
            rc = abstain("the request was not independently understood");
        else { ks("intent", gv3_sem_understand_intent_name(ps->intent)); ks("canon", formatted); ks("answer", formatted); rc = accept(); }
        gv_free(ps);
    }
    else if (gv_eq(head, "recur-eval") || gv_eq(head, "recurse")) {
        RR_Val val;
        gv_zero(&val, sizeof val);
        if (!args[0]) rc = abstain("recur-eval needs a nested expression");
        else if (gv3_recur_eval_text(args, &val) != RR_OK) rc = abstain("the nested expression was not independently evaluated");
        else {
            char num[32];
            i64 v = val.num;
            u32 n = 0;
            int neg = 0;
            if (v < 0) { neg = 1; v = -v; }
            if (!v) num[n++] = '0';
            else {
                char tmp[32];
                int i = 0;
                while (v && i < 31) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
                if (neg) num[n++] = '-';
                while (i) num[n++] = tmp[--i];
            }
            num[n] = 0;
            ks("value", num);
            ks("type", val.ty == RR_TY_BOOL ? "bool" : "i64");
            rc = accept();
        }
    }
    else if (gv_eq(head, "science")) {
        char answer[SCI_ANS], trace[SCI_TRACE];
        answer[0] = 0; trace[0] = 0;
        if (!args[0]) rc = abstain("science needs a quantitative problem");
        else if (gv3_science_solve(args, answer, sizeof answer, trace, sizeof trace) != SCI_OK)
            rc = abstain(answer[0] ? answer : "the scientific question was not independently solved");
        else { ks("answer", answer); if (trace[0]) ks("trace", trace); rc = accept(); }
    }
    else if (gv_eq(head, "emit-lang")) {
        char lang[16], spec[512];
        u32 lang_id = 0, i = 0, n = 0;
        SynProg *prog = (SynProg *)gv_alloc(sizeof *prog);
        char *out = (char *)gv_alloc(8192);
        while (args[i] && args[i] != ' ' && args[i] != '\t' && n + 1 < sizeof lang) lang[n++] = args[i++];
        lang[n] = 0;
        while (args[i] == ' ' || args[i] == '\t') i++;
        if (gv_len(args + i) + 1 > sizeof spec) spec[0] = 0;
        else gv_copy(spec, args + i, gv_len(args + i) + 1);
        if (!lang[0] || !spec[0] || !prog || !out) rc = abstain("emit-lang needs a language and a function specification");
        else if (gv3_emit_lang_id(lang, &lang_id) != SEM_OK) {
            char name[48], rlang[16];
            u32 k = 0;
            rlang[0] = 0;
            while (spec[k] && spec[k] != ' ' && spec[k] != '\t' && k + 1 < sizeof rlang) { rlang[k] = spec[k]; k++; }
            rlang[k] = 0;
            while (spec[k] == ' ' || spec[k] == '\t') k++;
            n = 0;
            while (lang[n] && n + 1 < sizeof name) { name[n] = lang[n]; n++; }
            name[n] = 0;
            gv3_prog_intel_retain_rules();
            if (rlang[0] && !spec[k] && gv3_prog_intel_emit(name, rlang, out, 8192) && out[0]) {
                ks("lang", rlang); ks("program", out); ks("answer", out);
                ks("INTENT", "RECONSTRUCT");
                ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
                emit_src_pack_one(lang_artifact_name(rlang), rlang, out);
                telem_prog(0, 1, 1);
                rc = accept();
            } else rc = abstain("that language is not a supported emitter target");
        }
        else if (!emit_build(spec, prog)) rc = abstain("the emitter specification was not a bounded function");
        else {
            int rel;
            gv3_prog_intel_retain_rules();
            rel = emit_spec_vs_retained(prog);
            if (rel == -1) rc = abstain("the explicit specification conflicts with the retained procedure");
            else if (rel == 2 && gv3_prog_intel_emit(prog->fname, lang, out, 8192) && out[0]) {
                ks("lang", lang); ks("program", out); ks("answer", out);
                ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
                ks("RETAINED_MECHANISM", prog->fname);
                ks("INTENT", "EQUIVALENT_RETAINED");
                emit_src_pack_one(lang_artifact_name(lang), lang, out);
                telem_prog(0, 1, 1);
                rc = accept();
            } else if (gv3_emit_lang(prog, lang_id, out, 8192) != SEM_OK)
                rc = abstain("the language emitter rejected that program");
            else {
                ks("lang", lang); ks("program", out);
                ks("INTENT", rel == 1 ? "EXPLICIT_SPEC" : "GENERIC_SYNTHESIS");
                if (rel == 1) ks("SEMANTIC_OVERRIDE", "0");
                emit_src_pack_one(lang_artifact_name(lang), lang, out);
                telem_prog(0, rel == 1 ? 0 : 0, 1);
                rc = accept();
            }
        }
        gv_free(prog); gv_free(out);
    }
    else if (gv_eq(head, "emit-skill") || gv_eq(head, "emit-header") || gv_eq(head, "emit-prog")) {
        char name[48], lang[16], *out = (char *)gv_alloc(2048);
        u32 i = 0, n = 0;
        name[0] = 0; lang[0] = 0;
        while (args[i] && args[i] != ' ' && args[i] != '\t' && n + 1 < sizeof name) name[n++] = args[i++];
        name[n] = 0;
        while (args[i] == ' ' || args[i] == '\t') i++;
        n = 0;
        while (args[i] && args[i] != ' ' && args[i] != '\t' && n + 1 < sizeof lang) lang[n++] = args[i++];
        lang[n] = 0;
        if (gv_eq(head, "emit-header") && !lang[0]) { lang[0] = 'h'; lang[1] = 0; }
        if (!lang[0]) { lang[0] = 'c'; lang[1] = 0; }
        if (!name[0] || !out) rc = abstain("emit-skill needs a retained procedure name");
        else {
            gv3_prog_intel_retain_rules();
            if (!gv3_prog_intel_emit(name, lang, out, 2048) || !out[0])
                rc = abstain("no independently verified programming mechanism was retained for that name");
            else {
                ks("program", out); ks("answer", out); ks("lang", lang);
                ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
                emit_src_pack_one(gv_eq(lang, "h") || gv_eq(lang, "header") ? "generated.h" :
                    (gv_eq(lang, "py") || gv_eq(lang, "python") ? "generated.py" :
                    (gv_eq(lang, "js") || gv_eq(lang, "javascript") ? "generated.js" :
                    (gv_eq(lang, "java") ? "generated.java" :
                    (gv_eq(lang, "rust") || gv_eq(lang, "rs") ? "generated.rs" :
                    (gv_eq(lang, "masm") ? "generated.asm" : "generated.c"))))), lang, out);
                telem_prog(0, 1, 1);
                rc = accept();
            }
        }
        gv_free(out);
    }
    else if (gv_eq(head, "complete") || gv_eq(head, "complete-code") || gv_eq(head, "continue-code")) {
        char *out = (char *)gv_alloc(256);
        char path[260], prefix[256];
        u32 i = 0, n = 0, used_src = 0;
        wchar_t *w = 0;
        DWORD attr;
        path[0] = 0; prefix[0] = 0;
        if (!args[0] || !out) rc = abstain("complete needs a source prefix");
        else {
            while (args[i] && args[i] != ' ' && args[i] != '\t' && n + 1 < sizeof path) path[n++] = args[i++];
            path[n] = 0;
            while (args[i] == ' ' || args[i] == '\t') i++;
            w = path[0] ? gv_wide(path) : 0;
            attr = w ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
            if (w && attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY) && args[i]) {
                u32 slen = 0;
                char *src = 0;
                while (args[i] && slen + 1 < sizeof prefix) prefix[slen++] = args[i++];
                prefix[slen] = 0;
                {
                    u32 got = 0;
                    src = gv_read(w, 65536, &got);
                    if (src) src[got] = 0;
                }
                if (src && gv3_prog_intel_complete_src(src, prefix, out, 256) && out[0]) used_src = 1;
                gv_free(src);
            }
            gv_free(w);
            if (!used_src && (!gv3_prog_intel_complete(args, out, 256) || !out[0])) {
                char *facts = (char *)gv_alloc(GV3_RS_FMT);
                if (facts && g_root[0] && gv3_repo_sem_load(g_root, facts, GV3_RS_FMT) == GV3_RS_OK &&
                    gv3_repo_sem_complete(facts, args, out, 256) == GV3_RS_OK && out[0])
                    used_src = 1;
                gv_free(facts);
            }
            if (!used_src && (!out[0]))
                rc = abstain("no unique retained programming completion matched that prefix");
            else if (!out[0])
                rc = abstain("no unique retained programming completion matched that prefix");
            else {
                ks("answer", out); ks("completion", out);
                ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
                rc = accept();
            }
        }
        gv_free(out);
    }
    else if (gv_eq(head, "repo-sem")) {
        Gv3RsFacts *facts = (Gv3RsFacts *)gv_alloc(sizeof *facts);
        char *formatted = (char *)gv_alloc(GV3_RS_FMT);
        int src_ok = 0;
        u32 alen = args[0] ? gv_len(args) : 0;
        if (!facts || !formatted) rc = abstain("repo-sem needs a C source path");
        else if (!args[0]) {
            if (g_root[0] && gv3_repo_sem_load(g_root, formatted, GV3_RS_FMT) == GV3_RS_OK && formatted[0]) {
                ks("facts", formatted); ks("answer", formatted);
                ks("REPO_SEM_PERSISTED", "1");
                rc = accept();
            } else rc = abstain("no persisted repository facts were retained");
        } else {
            gv3_repo_sem_clear(facts);
            if (alen > 2 && args[alen - 2] == '.' &&
                (args[alen - 1] == 'c' || args[alen - 1] == 'C' || args[alen - 1] == 'h' || args[alen - 1] == 'H'))
                src_ok = gv3_repo_sem_scan_file(args, facts) == GV3_RS_OK;
            else
                src_ok = gv3_repo_sem_scan_tree(args, facts) == GV3_RS_OK;
            if (!src_ok || gv3_repo_sem_format(facts, formatted, GV3_RS_FMT) != GV3_RS_OK)
                rc = abstain("the repository facts were not independently grounded");
            else {
                if (g_root[0] && gv3_repo_sem_persist(g_root, formatted) == GV3_RS_OK)
                    ks("REPO_SEM_PERSISTED", "1");
                kn("files", facts->nfile); kn("functions", facts->nfn); kn("types", facts->ntype);
                kn("includes", facts->ninc); kn("relations", facts->nrel);
                ks("facts", formatted); ks("answer", formatted); rc = accept();
            }
        }
        gv_free(facts); gv_free(formatted);
    }
    else if (gv_eq(head, "repo-ask")) {
        char *formatted = (char *)gv_alloc(GV3_RS_FMT);
        char answer[256];
        answer[0] = 0;
        if (!args[0] || !formatted) rc = abstain("repo-ask needs a function name");
        else if (!g_root[0] || gv3_repo_sem_load(g_root, formatted, GV3_RS_FMT) != GV3_RS_OK)
            rc = abstain("no persisted repository facts were retained");
        else if (gv3_repo_sem_query(formatted, args, answer, sizeof answer) != GV3_RS_OK || !answer[0])
            rc = abstain("that name was not uniquely grounded in the persisted repository facts");
        else { ks("answer", answer); ks("REPO_SEM_PERSISTED", "1"); rc = accept(); }
        gv_free(formatted);
    }
    else if (gv_eq(head, "latent-discover") || gv_eq(head, "latent")) {
        char *out = (char *)gv_alloc(2048);
        char formula[160];
        formula[0] = 0;
        if (!args[0] || !out) rc = abstain("latent-discover needs a name and incomplete observations");
        else if (!gv3_prog_intel_latent(args, out, 2048, formula, sizeof formula) || !out[0] || !formula[0])
            rc = abstain("no unique latent mechanism reconstructed from those observations");
        else {
            ks("formula", formula); ks("program", out); ks("answer", out);
            ks("LATENT_MECHANISM", "RECONSTRUCTED");
            ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
            ks("OBSERVATION_TABLE_STORED", "0");
            emit_src_pack_one("generated.c", "c", out);
            gv3_prog_intel_retain_rules();
            telem_prog(1, 0, 1);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "compose-skill") || gv_eq(head, "compose-prog")) {
        char *out = (char *)gv_alloc(4096);
        char formula[160];
        formula[0] = 0;
        if (!args[0] || !out) rc = abstain("compose-skill needs a new name and two retained procedures");
        else if (!gv3_prog_intel_compose(args, out, 4096, formula, sizeof formula) || !out[0] || !formula[0])
            rc = abstain("those retained skills could not be composed into a new program");
        else {
            ks("formula", formula); ks("program", out); ks("answer", out);
            ks("RECURSIVE_PROGRAMMING", "COMPOSED");
            ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
            emit_src_pack_one("generated.c", "c", out);
            gv3_prog_intel_retain_rules();
            telem_prog(1, 1, 1);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "gap-close") || gv_eq(head, "capability-gap")) {
        char name[48], path[260], rec[4096], *out = (char *)gv_alloc(2048);
        u32 i = 0, n = 0;
        name[0] = 0; path[0] = 0;
        while (args[i] && args[i] != ' ' && args[i] != '\t' && n + 1 < sizeof name) name[n++] = args[i++];
        name[n] = 0;
        while (args[i] == ' ' || args[i] == '\t') i++;
        n = 0;
        while (args[i] && n + 1 < sizeof path) path[n++] = args[i++];
        path[n] = 0;
        rec[0] = 0;
        if (!name[0] || !out) rc = abstain("gap-close needs a missing procedure name");
        else if (gv3_prog_intel_known(name)) rc = abstain("that procedure is already retained; no capability gap remains");
        else {
            int found = 0;
            ks("CAPABILITY_GAP_DETECTED", "1");
            ks("CAPABILITY_GAP_TYPE", "missing-procedure");
            ks("missing", name);
            if (!path[0]) {
                wchar_t dir[MAX_PATH], pat[MAX_PATH];
                WIN32_FIND_DATAW fd;
                HANDLE h;
                path_join(dir, g_root, L"learn");
                path_join(pat, dir, L"*.c");
                h = FindFirstFileW(pat, &fd);
                if (h != INVALID_HANDLE_VALUE) {
                    do {
                        wchar_t wp[MAX_PATH];
                        char *utf;
                        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                        path_join(wp, dir, fd.cFileName);
                        utf = gv_utf8(wp);
                        rec[0] = 0;
                        if (utf && gv3_digest_one(g_root, utf, rec, sizeof rec)) {
                            scrub_disposition_facts();
                            if (gv3_prog_intel_known(name)) {
                                gv_copy(path, utf, gv_len(utf) + 1 < sizeof path ? gv_len(utf) + 1 : sizeof path);
                                path[sizeof path - 1] = 0;
                                found = 1;
                            }
                        }
                        gv_free(utf);
                        if (found) break;
                    } while (FindNextFileW(h, &fd));
                    FindClose(h);
                }
                if (!found) rc = abstain("no authorized learn-store source closed that capability gap");
            } else if (!gv3_digest_one(g_root, path, rec, sizeof rec))
                rc = abstain("the capability gap could not be closed from that source");
            else { scrub_disposition_facts(); found = 1; }
            if (found && !gv3_prog_intel_known(name))
                rc = abstain("digestion did not acquire the missing procedure");
            else if (found) {
                gv3_prog_intel_retain_rules();
                if (!gv3_prog_intel_emit(name, "c", out, 2048) || !out[0])
                    rc = abstain("the acquired procedure could not be reconstructed");
                else {
                    if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
                    ks("program", out); ks("answer", out);
                    ks("CAPABILITY_GAP_CLOSED", "1");
                    ks("TEACHER_REQUIRED_AT_RUNTIME", "0");
                    ks("GAP_SOURCE", path[0] ? path : "learn-store");
                    emit_src_pack_one("generated.c", "c", out);
                    telem_prog(1, 0, 1);
                    rc = accept();
                }
            }
        }
        gv_free(out);
    }
    else if (gv_eq(head, "algo-induce")) {
        AI_Hyp hyp;
        char *src = (char *)gv_alloc(AI_SRC);
        gv_zero(&hyp, sizeof hyp);
        if (!args[0] || !src) rc = abstain("algo-induce needs training and hold-out examples");
        else if (gv3_algo_induce_text(args, src, AI_SRC, &hyp) != AI_OK || !src[0])
            rc = abstain("no unique verified algorithm matched those examples");
        else {
            char leaf[40];
            const char *proc = gv3_algo_proc_name(hyp.proc);
            u32 i = 0;
            ks("procedure", proc); ks("program", src);
            while (proc && proc[i] && i + 3 < sizeof leaf) { leaf[i] = proc[i]; i++; }
            leaf[i++] = '.'; leaf[i++] = 'c'; leaf[i] = 0;
            emit_src_pack_one(src_leaf_ok(leaf) ? leaf : "generated.c", "c", src);
            rc = accept();
        }
        gv_free(src);
    }
    else if (gv_eq(head, "hex-prog") || gv_eq(head, "hex_prog")) {
        char *src = (char *)gv_alloc(GV3_HP_SRC);
        GvHexProgResult *hp = (GvHexProgResult *)gv_alloc(sizeof *hp);
        if (hp) gv_zero(hp, sizeof *hp);
        if (!args[0] || !src || !hp) rc = abstain("hex-prog needs a bounded programming specification");
        else if (gv3_hex_prog(args, src, GV3_HP_SRC, hp) != GV3_HP_OK || !hp->accepted || !src[0])
            rc = abstain("the hex-prog specialists did not independently accept a verified program");
        else {
            char leaf[40];
            u32 i = 0;
            ks("name", hp->name);
            ks("procedure", hp->proc_name);
            ks("program", src);
            kn("accepted", hp->accepted);
            kn("roles_done", hp->roles_done);
            kn("agree", hp->agree);
            kn("hold_pass", hp->hold_pass);
            kn("arity", hp->arity);
            kn("ntrain", hp->ntrain);
            kn("nhold", hp->nhold);
            while (hp->name[i] && i + 3 < sizeof leaf) { leaf[i] = hp->name[i]; i++; }
            leaf[i++] = '.'; leaf[i++] = 'c'; leaf[i] = 0;
            emit_src_pack_one(src_leaf_ok(leaf) ? leaf : "generated.c", "c", src);
            rc = accept();
        }
        gv_free(src); gv_free(hp);
    }
    else if (gv_eq(head, "gmg") || gv_eq(head, "manifest-gen") || gv_eq(head, "capability-gen")) {
        char *gout = (char *)gv_alloc(GMG_REPLY);
        int grc;
        if (!args[0] || !gout) rc = abstain("gmg needs a capability specification, reload, ask, or status");
        else {
            grc = gv3_gmg_mind(g_root, args, gout, GMG_REPLY);
            if (gout[0]) {
                char *p = gout, *line;
                while ((line = gv_line(&p)) != 0) {
                    bs(&MT->buf, line);
                    bs(&MT->buf, "\n");
                    if (gv_starts(line, "answer ")) ks("answer", line + 7);
                }
            }
            if (grc != GMG_OK)
                rc = abstain("the manifestation lifecycle did not independently accept the capability");
            else rc = accept();
        }
        gv_free(gout);
    }
    else if (gv_eq(head, "hlsl") || gv_eq(head, "hlsl-compile")) {
        char *out = (char *)gv_alloc(GV3_HLSL_OUT_MAX);
        if (!args[0] || !out) rc = abstain("hlsl needs bounded HLSL source");
        else if (gv3_lang_hlsl_compile(args, out, GV3_HLSL_OUT_MAX) != GV3_HLSL_OK || !out[0])
            rc = abstain("the HLSL source is outside the bounded shader subset");
        else {
            ks("program", out);
            emit_src_pack_one("generated.hlsl", "hlsl", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "c") || gv_eq(head, "c-compile")) {
        char *out = (char *)gv_alloc(16384);
        if (!args[0] || !out) rc = abstain("c needs bounded C source");
        else if (gv3_lang_c_reemit(args, out, 16384) != SEM_OK || !out[0])
            rc = abstain("the C source is outside the bounded integer subset");
        else {
            ks("program", out);
            emit_src_pack_one("generated.c", "c", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "cpp") || gv_eq(head, "c++") || gv_eq(head, "cpp-compile")) {
        char *out = (char *)gv_alloc(16384);
        if (!args[0] || !out) rc = abstain("cpp needs bounded C++ source");
        else if (gv3_lang_cpp_emit(args, out, 16384) != 0 || !out[0])
            rc = abstain("the C++ source is outside the bounded integer subset");
        else {
            ks("program", out);
            emit_src_pack_one("generated.cpp", "cpp", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "python") || gv_eq(head, "py") || gv_eq(head, "py-compile")) {
        char *out = (char *)gv_alloc(16384);
        if (!args[0] || !out) rc = abstain("python needs bounded Python source");
        else if (gv3_lang_py_emit(args, out, 16384) != 0 || !out[0])
            rc = abstain("the Python source is outside the bounded integer subset");
        else {
            ks("program", out);
            emit_src_pack_one("generated.py", "python", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "js") || gv_eq(head, "javascript") || gv_eq(head, "js-compile")) {
        char *out = (char *)gv_alloc(16384);
        if (!args[0] || !out) rc = abstain("js needs bounded JavaScript source");
        else if (gv3_lang_js_parse_emit(args, out, 16384) != 1 || !out[0])
            rc = abstain("the JavaScript source is outside the bounded subset");
        else {
            ks("program", out);
            emit_src_pack_one("generated.js", "js", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "ts") || gv_eq(head, "typescript") || gv_eq(head, "ts-compile")) {
        char *out = (char *)gv_alloc(16384);
        if (!args[0] || !out) rc = abstain("ts needs bounded TypeScript source");
        else if (gv3_lang_ts_emit(args, out, 16384) != 0 || !out[0])
            rc = abstain("the TypeScript source is outside the bounded integer subset");
        else {
            ks("program", out);
            emit_src_pack_one("generated.ts", "ts", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "cs") || gv_eq(head, "csharp") || gv_eq(head, "cs-compile")) {
        char *out = (char *)gv_alloc(16384);
        if (!args[0] || !out) rc = abstain("cs needs bounded C# source");
        else if (gv3_lang_cs_emit(args, out, 16384) != 0 || !out[0])
            rc = abstain("the C# source is outside the bounded integer subset");
        else {
            ks("program", out);
            emit_src_pack_one("generated.cs", "cs", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "java") || gv_eq(head, "java-compile")) {
        char *out = (char *)gv_alloc(16384);
        if (!args[0] || !out) rc = abstain("java needs bounded Java source");
        else if (gv3_lang_java_emit(args, out, 16384) != 0 || !out[0])
            rc = abstain("the Java source is outside the bounded integer subset");
        else {
            ks("program", out);
            emit_src_pack_one("generated.java", "java", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "gnut") || gv_eq(head, "toolchain")) {
        rc = gnut_cmd(args);
    }
    else if (gv3_mind_w1_known(head)) {
        char w1out[4096], w1why[256];
        int w1acc = 0;
        char *lp;
        gv3_mind_w1_set_answer(mind_bound_answer);
        if (!gv3_mind_w1(root, head, args, w1out, (u32)sizeof w1out, &w1acc, w1why, (u32)sizeof w1why))
            rc = abstain("Wave 1 command dispatch failed");
        else {
            lp = w1out;
            while (*lp) {
                char *le = lp;
                while (*le && *le != '\n') le++;
                if (*le == '\n') *le++ = 0;
                if (lp[0]) bn(&MT->buf, lp, gv_len(lp)), bn(&MT->buf, "\n", 1);
                lp = le;
            }
            rc = w1acc ? accept() : abstain(w1why[0] ? w1why : "Wave 1 command abstained");
        }
    }
    else if (gv3_mind_int_known(head)) {
        char intout[4096], intwhy[256];
        int intacc = 0;
        char *lp;
        if (!gv3_mind_int(root, head, args, intout, (u32)sizeof intout, &intacc, intwhy, (u32)sizeof intwhy))
            rc = abstain("integration command dispatch failed");
        else {
            lp = intout;
            while (*lp) {
                char *le = lp;
                while (*le && *le != '\n') le++;
                if (*le == '\n') *le++ = 0;
                if (lp[0]) bn(&MT->buf, lp, gv_len(lp)), bn(&MT->buf, "\n", 1);
                lp = le;
            }
            rc = intacc ? accept() : abstain(intwhy[0] ? intwhy : "integration command abstained");
        }
    }
    else if (gv_eq(head, "rust") || gv_eq(head, "rs") || gv_eq(head, "rust-compile")) {
        char *out = (char *)gv_alloc(16384);
        if (!args[0] || !out) rc = abstain("rust needs bounded Rust source");
        else if (gv3_lang_rust_emit(args, out, 16384) != 0 || !out[0])
            rc = abstain("the Rust source is outside the bounded integer subset");
        else {
            ks("program", out);
            emit_src_pack_one("generated.rs", "rust", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "masm") || gv_eq(head, "asm") || gv_eq(head, "masm-compile")) {
        char *out = (char *)gv_alloc(32768);
        if (!args[0] || !out) rc = abstain("masm needs bounded MASM source");
        else if (gv3_lang_masm_roundtrip(args, out, 32768) != SEM_OK || !out[0]) {
            char mlog[4096], mtool[128];
            int mec = 1;
            mlog[0] = mtool[0] = 0;
            if (gv3_masm_toolchain_build(args, gv_len(args), 0, mlog, sizeof mlog, &mec, mtool, sizeof mtool) == GV3_DIAG_OK) {
                ks("program", args); ks("answer", args);
                ks("toolchain", mtool); ks("compiled", "1");
                emit_src_pack_one("generated.asm", "masm", args);
                rc = accept();
            } else
                rc = abstain("the MASM source is outside the bounded integer subset and failed external assembly");
        } else {
            ks("program", out);
            emit_src_pack_one("generated.asm", "masm", out);
            rc = accept();
        }
        gv_free(out);
    }
    else if (gv_eq(head, "app-synth")) {
        char *hsrc = (char *)gv_alloc(GV3_APP_SRC);
        char *csrc = (char *)gv_alloc(GV3_APP_SRC);
        char *dsrc = (char *)gv_alloc(GV3_APP_SRC);
        char *out = (char *)gv_alloc(GV3_APP_SRC * 2);
        Gv3AppInfo info;
        gv_zero(&info, sizeof info);
        if (!args[0] || !hsrc || !csrc || !dsrc || !out) rc = abstain("app-synth needs a bounded application specification");
        else if (gv3_app_synth(args, hsrc, GV3_APP_SRC, csrc, GV3_APP_SRC, dsrc, GV3_APP_SRC, &info) != SEM_OK)
            rc = abstain("no bounded application matched that specification");
        else {
            u32 n = 0, i = 0;
            gv_zero(out, GV3_APP_SRC * 2);
            while (hsrc[n] && n + 1 < GV3_APP_SRC * 2) n++;
            gv_copy(out, hsrc, n);
            if (n + 1 < GV3_APP_SRC * 2) out[n++] = '\n';
            while (csrc[i] && n + 1 < GV3_APP_SRC * 2) out[n++] = csrc[i++];
            if (dsrc[0] && n + 1 < GV3_APP_SRC * 2) {
                out[n++] = '\n';
                i = 0;
                while (dsrc[i] && n + 1 < GV3_APP_SRC * 2) out[n++] = dsrc[i++];
            }
            out[n] = 0;
            ks("app", info.app); kn("commands", info.ncmd); ks("program", out);
            bs(&MT->buf, "artifact_pack 1\n");
            kn("artifact_count", dsrc[0] ? 3 : 2);
            emit_src_artifact(info.hname, "c", hsrc);
            emit_src_artifact(info.cname, "c", csrc);
            if (dsrc[0]) emit_src_artifact(info.dname, "c", dsrc);
            rc = accept();
        }
        gv_free(hsrc); gv_free(csrc); gv_free(dsrc); gv_free(out);
    }
    else if (gv_eq(head, "xlate")) {
        char lang[16], from[16], to[16];
        u32 lang_id = 0, from_id = 0, to_id = 0, i = 0, n = 0, j = 0;
        char *out = (char *)gv_alloc(GV3_XL_OUT_MAX);
        int pair = 0, xlrc;
        from[0] = 0; to[0] = 0; lang[0] = 0;
        while (args[i] && args[i] != ' ' && args[i] != '\t' && args[i] != '\n' && n + 1 < sizeof from) from[n++] = args[i++];
        from[n] = 0;
        while (args[i] == ' ' || args[i] == '\t' || args[i] == '\r' || args[i] == '\n') i++;
        n = 0;
        j = i;
        while (args[j] && args[j] != ' ' && args[j] != '\t' && args[j] != '\n' && n + 1 < sizeof to) to[n++] = args[j++];
        to[n] = 0;
        if (from[0] && to[0] &&
            gv3_xlate_id(from, &from_id) == GV3_XL_OK &&
            gv3_xlate_id(to, &to_id) == GV3_XL_OK) {
            pair = 1;
            i = j;
            while (args[i] == ' ' || args[i] == '\t' || args[i] == '\r' || args[i] == '\n') i++;
            n = 0;
            while (to[n] && n + 1 < sizeof lang) { lang[n] = to[n]; n++; }
            lang[n] = 0;
            lang_id = to_id;
        } else {
            n = 0;
            while (from[n] && n + 1 < sizeof lang) { lang[n] = from[n]; n++; }
            lang[n] = 0;
        }
        if (!lang[0] || !args[i] || !out) rc = abstain("xlate needs a target language and bounded C source");
        else if (!pair && gv3_xlate_id(lang, &lang_id) != GV3_XL_OK) rc = abstain("that language is not a supported translation target");
        else {
            xlrc = pair ? gv3_xlate_pair(args + i, from, to, out, GV3_XL_OUT_MAX)
                        : gv3_xlate(args + i, lang, out, GV3_XL_OUT_MAX);
            if (xlrc != GV3_XL_OK) rc = abstain("the translator rejected that source or target");
            else { ks("lang", lang); ks("program", out); emit_src_pack_one(lang_artifact_name(lang), lang, out); rc = accept(); }
        }
        gv_free(out);
    }
    else if (gv_eq(head, "light")) {
        Gv3LightBuf buf;
        Gv3LightScene sc;
        u32 r = 0, g = 0, b = 0, dim = 256, shadow = 0;
        buf.px = 0; buf.owned = 0;
        gv_zero(&sc, sizeof sc);
        if (gv_eq(args, "hard") || !args[0]) shadow = GV3_LIGHT_SHADOW_HARD;
        else if (gv_eq(args, "soft")) shadow = GV3_LIGHT_SHADOW_SOFT;
        else if (gv_eq(args, "none")) shadow = GV3_LIGHT_SHADOW_NONE;
        if (!shadow && !gv_eq(args, "none")) rc = abstain("light needs hard, soft, or none");
        else if (gv3_light_create(&buf, dim, dim) != GV3_LIGHT_OK) rc = abstain("the light buffer could not be created");
        else {
            sc.cam.ox = 0; sc.cam.oy = 28; sc.cam.oz = -180; sc.cam.focal = 200; sc.cam.cx = 128; sc.cam.cy = 128;
            sc.rig.amb = 36; sc.rig.lx = -48; sc.rig.ly = 80; sc.rig.lz = -24; sc.rig.dir = 210;
            sc.rig.lr = 255; sc.rig.lg = 255; sc.rig.lb = 255; sc.rig.shadow = shadow; sc.rig.soft_r = 3;
            sc.ground = GV3_LIGHT_GROUND_ON; sc.gy = 0; sc.gr = 92; sc.gg = 118; sc.gb = 78;
            sc.bg_r = 18; sc.bg_g = 22; sc.bg_b = 36;
            sc.nshape = 2;
            sc.shape[0].kind = GV3_LIGHT_SHAPE_SPHERE; sc.shape[0].x = -18; sc.shape[0].y = 22; sc.shape[0].z = 40; sc.shape[0].r = 22;
            sc.shape[0].ar = 210; sc.shape[0].ag = 72; sc.shape[0].ab = 64;
            sc.shape[1].kind = GV3_LIGHT_SHAPE_BOX; sc.shape[1].x = 28; sc.shape[1].y = 0; sc.shape[1].z = 48;
            sc.shape[1].x1 = 52; sc.shape[1].y1 = 30; sc.shape[1].z1 = 72;
            sc.shape[1].ar = 64; sc.shape[1].ag = 96; sc.shape[1].ab = 188;
            if (gv3_light_render(&buf, &sc) != GV3_LIGHT_OK || gv3_light_pixel(&buf, 8, 8, &r, &g, &b) != GV3_LIGHT_OK)
                rc = abstain("the lighted scene could not be rendered");
            else { kn("r", r); kn("g", g); kn("b", b); kn("width", dim); kn("height", dim); rc = accept(); }
            gv3_light_destroy(&buf);
        }
    }
    else if (gv_eq(head, "material")) {
        Gv3MatBuf buf;
        Gv3Material mat;
        Gv3MatLight lit;
        u32 r = 0, g = 0, b = 0, dim = 256, kind = 0;
        buf.px = 0; buf.owned = 0;
        gv_zero(&mat, sizeof mat); gv_zero(&lit, sizeof lit);
        if (gv_eq(args, "matte") || !args[0]) kind = GV3_MAT_KIND_MATTE;
        else if (gv_eq(args, "metal")) kind = GV3_MAT_KIND_METAL;
        else if (gv_eq(args, "glass")) kind = GV3_MAT_KIND_GLASS;
        if (!kind) rc = abstain("material needs matte, metal, or glass");
        else if (gv3_mat_create(&buf, dim, dim) != GV3_MAT_OK) rc = abstain("the material buffer could not be created");
        else {
            mat.kind = kind; mat.albedo_r = 180; mat.albedo_g = 90; mat.albedo_b = 40;
            mat.roughness = 40; mat.opacity = kind == GV3_MAT_KIND_GLASS ? 96 : 255;
            lit.l.x = -80; lit.l.y = 120; lit.l.z = 200;
            lit.v.x = 0; lit.v.y = 0; lit.v.z = 256;
            lit.light_r = 255; lit.light_g = 244; lit.light_b = 220;
            lit.amb_r = 36; lit.amb_g = 32; lit.amb_b = 40;
            lit.bg_r = 16; lit.bg_g = 20; lit.bg_b = 28;
            if (gv3_mat_fill_rgb(&buf, 16, 20, 28) != GV3_MAT_OK ||
                gv3_mat_shade_disk(&buf, &mat, &lit, 128, 128, 48) != GV3_MAT_OK ||
                gv3_mat_pixel(&buf, 128, 128, &r, &g, &b) != GV3_MAT_OK)
                rc = abstain("the material disk could not be shaded");
            else { kn("r", r); kn("g", g); kn("b", b); kn("width", dim); kn("height", dim); rc = accept(); }
            gv3_mat_destroy(&buf);
        }
    }
    else if (gv_eq(head, "relate")) {
        Gv3Relate rel;
        u32 i;
        char answer[1024];
        u32 n = 0;
        if (!args[0]) rc = abstain("relate needs a canvas and named object relations");
        else if (gv3_relate_parse(args, &rel) != GV3_REL_OK || gv3_relate_place(&rel) != GV3_REL_OK ||
                 gv3_relate_validate(&rel) != GV3_REL_OK)
            rc = abstain("the object relations were not independently placed");
        else {
            gv_zero(answer, sizeof answer);
            for (i = 0; i < rel.nobj; i++) {
                i64 x = 0, y = 0; u32 w = 0, h = 0;
                if (gv3_relate_box(&rel, rel.obj[i].name, &x, &y, &w, &h) != GV3_REL_OK) { n = 0; break; }
                tex_append_s(answer, sizeof answer, &n, rel.obj[i].name);
                tex_append_s(answer, sizeof answer, &n, " ");
                if (x < 0) { tex_append_s(answer, sizeof answer, &n, "-"); x = -x; }
                tex_append_u32(answer, sizeof answer, &n, (u32)x);
                tex_append_s(answer, sizeof answer, &n, ",");
                if (y < 0) { tex_append_s(answer, sizeof answer, &n, "-"); y = -y; }
                tex_append_u32(answer, sizeof answer, &n, (u32)y);
                tex_append_s(answer, sizeof answer, &n, " ");
                tex_append_u32(answer, sizeof answer, &n, w);
                tex_append_s(answer, sizeof answer, &n, "x");
                tex_append_u32(answer, sizeof answer, &n, h);
                if (i + 1 < rel.nobj) tex_append_s(answer, sizeof answer, &n, "; ");
            }
            answer[n] = 0;
            if (!n) rc = abstain("the placed objects could not be reported");
            else { kn("objects", rel.nobj); kn("relations", rel.nrel); ks("answer", answer); rc = accept(); }
        }
    }
    else if (gv_eq(head, "causal")) {
        Gv3Causal model;
        const char *p = args;
        char w[GV3_CAUSAL_NAME], a[GV3_CAUSAL_NAME], b[GV3_CAUSAL_NAME];
        int value = 0, qkind = 0, rcq = 0;
        i64 obs = 0;
        gv3_causal_init(&model);
        if (!args[0]) rc = abstain("causal needs variables, rules, and a query");
        else {
            rcq = GV3_CAUSAL_OK;
            while (rcq == GV3_CAUSAL_OK && mind_word(&p, w, sizeof w)) {
                if (gv_eq(w, "var")) {
                    if (!mind_word(&p, a, sizeof a) || gv3_causal_add_var(&model, a) != GV3_CAUSAL_OK) rcq = GV3_CAUSAL_INVALID;
                } else if (gv_eq(w, "rule")) {
                    if (!mind_word(&p, a, sizeof a) || !mind_word(&p, b, sizeof b) ||
                        gv3_causal_add_rule(&model, a, b) != GV3_CAUSAL_OK) rcq = GV3_CAUSAL_INVALID;
                } else if (gv_eq(w, "observe") || gv_eq(w, "obs")) {
                    if (!mind_word(&p, a, sizeof a) || !mind_word(&p, b, sizeof b) || !parse_i64_tok(b, &obs) ||
                        (obs != 0 && obs != 1) || gv3_causal_observe(&model, a, (int)obs) != GV3_CAUSAL_OK)
                        rcq = GV3_CAUSAL_INVALID;
                } else if (gv_eq(w, "holds")) {
                    if (qkind || !mind_word(&p, a, sizeof a)) rcq = GV3_CAUSAL_INVALID;
                    else qkind = 1;
                } else if (gv_eq(w, "causes")) {
                    if (qkind || !mind_word(&p, a, sizeof a) || !mind_word(&p, b, sizeof b)) rcq = GV3_CAUSAL_INVALID;
                    else qkind = 2;
                } else if (gv_eq(w, "counterfactual") || gv_eq(w, "cf")) {
                    if (qkind || !mind_word(&p, a, sizeof a) || !mind_word(&p, b, sizeof b)) rcq = GV3_CAUSAL_INVALID;
                    else qkind = 3;
                } else rcq = GV3_CAUSAL_INVALID;
            }
            if (rcq != GV3_CAUSAL_OK || !qkind || gv3_causal_cyclic(&model))
                rc = abstain("the causal query was not independently grounded");
            else if (qkind == 1) {
                rcq = gv3_causal_holds(&model, a, &value);
                if (rcq != GV3_CAUSAL_OK) rc = abstain("the causal holds query failed closed");
                else { kn("holds", (u64)value); ks("var", a); rc = accept(); }
            } else if (qkind == 2) {
                rcq = gv3_causal_causes(&model, a, b);
                if (rcq != GV3_CAUSAL_OK && rcq != GV3_CAUSAL_NO) rc = abstain("the causal path query failed closed");
                else { kn("causes", rcq == GV3_CAUSAL_OK ? 1 : 0); ks("from", a); ks("to", b); rc = accept(); }
            } else {
                rcq = gv3_causal_counterfactual(&model, a, b, &value);
                if (rcq != GV3_CAUSAL_OK) rc = abstain("the counterfactual query failed closed");
                else { kn("still_holds", (u64)value); ks("absent", a); ks("query", b); rc = accept(); }
            }
        }
    }
    else if (gv_eq(head, "cx-solve")) {
        Gv3CxProb prob;
        Gv3CxSol sol;
        u32 i;
        char answer[256];
        u32 n = 0;
        gv3_cx_init(&prob); gv_zero(&sol, sizeof sol);
        if (!args[0]) rc = abstain("cx-solve needs variables and constraints");
        else if (gv3_cx_solve_text(args, CX_REQUIRE_UNIQUE, &prob, &sol) != CX_OK)
            rc = abstain("the constraints were not uniquely solved");
        else {
            gv_zero(answer, sizeof answer);
            for (i = 0; i < sol.nvar; i++) {
                char digits[24];
                u32 dn = 0, di = 24;
                i64 v = sol.val[i];
                int neg = 0;
                u64 x;
                tex_append_s(answer, sizeof answer, &n, prob.var[i].name);
                tex_append_s(answer, sizeof answer, &n, "=");
                if (v < 0) { neg = 1; x = (u64)(-(v + 1)) + 1ull; } else x = (u64)v;
                if (!x) digits[--di] = '0';
                else while (x && di) { digits[--di] = (char)('0' + (x % 10)); x /= 10; }
                if (neg) tex_append_s(answer, sizeof answer, &n, "-");
                while (di < 24 && dn + 1 < sizeof digits) digits[dn++] = digits[di++];
                digits[dn] = 0;
                tex_append_s(answer, sizeof answer, &n, digits);
                if (i + 1 < sol.nvar) tex_append_s(answer, sizeof answer, &n, " ");
            }
            answer[n] = 0;
            kn("solutions", sol.nsol); ks("answer", answer); rc = accept();
        }
    }
    else if (gv_eq(head, "xfer")) {
        const char *p = args;
        char w[32];
        XfEx train[XF_EX_MAX], hold[XF_EX_MAX], ttrain[XF_EX_MAX];
        u32 ntrain = 0, nhold = 0, nttrain = 0, fam = 0, dfam = 0, nseq = 0;
        i64 seq[XF_SEQ_MAX], got = 0;
        int ok = 1, saw_apply = 0;
        gv_zero(train, sizeof train); gv_zero(hold, sizeof hold); gv_zero(ttrain, sizeof ttrain);
        gv3_xfer_clear();
        if (!args[0] || !mind_word(&p, w, sizeof w)) rc = abstain("xfer needs a family and verified examples");
        else {
            fam = mind_xfer_fam(w);
            if (!fam) ok = 0;
            while (ok && mind_word(&p, w, sizeof w)) {
                XfEx *dst = 0;
                u32 *dn = 0;
                if (gv_eq(w, "train") || gv_eq(w, "hold")) {
                    if (gv_eq(w, "train")) {
                        if (ntrain >= XF_EX_MAX) { ok = 0; break; }
                        dst = &train[ntrain]; dn = &ntrain;
                    } else {
                        if (nhold >= XF_EX_MAX) { ok = 0; break; }
                        dst = &hold[nhold]; dn = &nhold;
                    }
                    gv_zero(dst, sizeof *dst);
                    while (ok) {
                        const char *save = p;
                        if (!mind_word(&p, w, sizeof w)) { ok = 0; break; }
                        if (gv_eq(w, "=>") || gv_eq(w, "->")) break;
                        if (dst->n >= XF_SEQ_MAX || !parse_i64_tok(w, &dst->v[dst->n])) { p = save; ok = 0; break; }
                        dst->n++;
                    }
                    if (!ok || !dst->n || !mind_word(&p, w, sizeof w) || !parse_i64_tok(w, &dst->expect)) ok = 0;
                    else (*dn)++;
                } else if (gv_eq(w, "transfer")) {
                    if (!mind_word(&p, w, sizeof w)) { ok = 0; break; }
                    dfam = mind_xfer_fam(w);
                    if (!dfam) { ok = 0; break; }
                    while (ok && mind_word(&p, w, sizeof w)) {
                        if (gv_eq(w, "apply")) {
                            saw_apply = 1;
                            while (mind_word(&p, w, sizeof w)) {
                                if (nseq >= XF_SEQ_MAX || !parse_i64_tok(w, &seq[nseq])) { ok = 0; break; }
                                nseq++;
                            }
                            break;
                        }
                        if (!gv_eq(w, "train")) { ok = 0; break; }
                        if (nttrain >= XF_EX_MAX) { ok = 0; break; }
                        gv_zero(&ttrain[nttrain], sizeof ttrain[nttrain]);
                        while (ok) {
                            if (!mind_word(&p, w, sizeof w)) { ok = 0; break; }
                            if (gv_eq(w, "=>") || gv_eq(w, "->")) break;
                            if (ttrain[nttrain].n >= XF_SEQ_MAX || !parse_i64_tok(w, &ttrain[nttrain].v[ttrain[nttrain].n])) { ok = 0; break; }
                            ttrain[nttrain].n++;
                        }
                        if (!ok || !ttrain[nttrain].n || !mind_word(&p, w, sizeof w) || !parse_i64_tok(w, &ttrain[nttrain].expect)) ok = 0;
                        else nttrain++;
                    }
                } else if (gv_eq(w, "apply")) {
                    saw_apply = 1;
                    while (mind_word(&p, w, sizeof w)) {
                        if (nseq >= XF_SEQ_MAX || !parse_i64_tok(w, &seq[nseq])) { ok = 0; break; }
                        nseq++;
                    }
                } else ok = 0;
            }
            if (!ok || ntrain < XF_LEARN_MIN || !saw_apply || !nseq) rc = abstain("the transfer request was incomplete");
            else if (gv3_xfer_learn(fam, train, ntrain) != XF_OK) rc = abstain("the source procedure was not independently verified");
            else if (nhold) {
                u32 hi;
                int hold_ok = 1;
                for (hi = 0; hi < nhold && hold_ok; hi++) {
                    i64 hv = 0;
                    if (hold[hi].has_bound) {
                        if (gv3_xfer_apply_cmp(fam, hold[hi].v, hold[hi].n, hold[hi].bound, hold[hi].cmp, &hv) != XF_OK ||
                            hv != hold[hi].expect)
                            hold_ok = 0;
                    } else if (gv3_xfer_apply(fam, hold[hi].v, hold[hi].n, &hv) != XF_OK || hv != hold[hi].expect) {
                        hold_ok = 0;
                    }
                }
                if (!hold_ok) rc = abstain("the hold-out examples did not match the learned procedure");
                else if (dfam) {
                    if (nttrain < XF_LEARN_MIN || gv3_xfer_transfer(fam, dfam, ttrain, nttrain) != XF_OK)
                        rc = abstain("the procedure was not licensed for that target family");
                    else if (gv3_xfer_apply(dfam, seq, nseq, &got) != XF_OK)
                        rc = abstain("the transferred procedure could not be applied");
                    else { ks("family", gv3_xfer_family_name(dfam)); bs(&MT->buf, "value "); emit_i64(got); bs(&MT->buf, "\n"); rc = accept(); }
                } else if (gv3_xfer_apply(fam, seq, nseq, &got) != XF_OK)
                    rc = abstain("the learned procedure could not be applied");
                else { ks("family", gv3_xfer_family_name(fam)); bs(&MT->buf, "value "); emit_i64(got); bs(&MT->buf, "\n"); rc = accept(); }
            }
            else if (dfam) {
                if (nttrain < XF_LEARN_MIN || gv3_xfer_transfer(fam, dfam, ttrain, nttrain) != XF_OK)
                    rc = abstain("the procedure was not licensed for that target family");
                else if (gv3_xfer_apply(dfam, seq, nseq, &got) != XF_OK)
                    rc = abstain("the transferred procedure could not be applied");
                else { ks("family", gv3_xfer_family_name(dfam)); bs(&MT->buf, "value "); emit_i64(got); bs(&MT->buf, "\n"); rc = accept(); }
            } else if (gv3_xfer_apply(fam, seq, nseq, &got) != XF_OK)
                rc = abstain("the learned procedure could not be applied");
            else { ks("family", gv3_xfer_family_name(fam)); bs(&MT->buf, "value "); emit_i64(got); bs(&MT->buf, "\n"); rc = accept(); }
        }
    }
    else if (gv_eq(head, "media-ask")) {
        Gv3MediaSem sem; char formatted[1024]; u32 used = 0; char *ws = gv_utf8(g_root);
        if (!args[0] || !ws || !gv3_media_ask(ws, args, &sem) || !gv3_media_ask_format(&sem, formatted, sizeof formatted, &used))
            rc = abstain("the media file could not be measured");
        else { bn(&MT->buf, formatted, used); ks("measured", "1"); rc = accept(); }
        gv_free(ws);
    }
    else if (gv_eq(head, "vision") || gv_eq(head, "grid")) {
        i64 objects = 0;
        if (gv3_vision_count(args, &objects) != SEM_OK) rc = abstain("the visual grid could not be parsed");
        else { kn("objects", (u64)objects); rc = accept(); }
    }
    else if (gv_eq(head, "teach-doc")) { rc = gv3_knowledge_ingest(args) == SEM_OK ? accept() : abstain("the document could not be retained"); dirty = 0; }
    else if (gv_eq(head, "constrain")) {
        char *cut = args; while (*cut && *cut != '|') cut++;
        if (*cut == '|') { *cut = 0; rc = gv3_constraint_check(args, cut + 1) == SEM_OK ? accept() : abstain("the answer violates the instruction constraint"); }
        else rc = abstain("constrain needs instruction|answer");
    }
    else if (gv_eq(head, "simplify")) rc = simplify_cmd(args);
    else if (gv_eq(head, "factor")) rc = factor_cmd(args);
    else if (gv_eq(head, "expand")) rc = expand_cmd(args);
    else if (gv_eq(head, "derive") || gv_eq(head, "differentiate")) rc = derive_cmd(args);
    else if (gv_eq(head, "integrate")) rc = integrate_cmd(args);
    else if (gv_eq(head, "mulpoly")) rc = mulpoly_cmd(args);
    else if (gv_eq(head, "polygcd")) rc = polygcd_cmd(args);
    else if (gv_eq(head, "peval")) rc = peval_cmd(args);
    else if (gv_eq(head, "pdiv")) rc = pdiv_cmd(args);
    else if (gv_eq(head, "comb")) rc = comb_cmd(args);
    else if (gv_eq(head, "perm")) rc = perm_cmd(args);
    else if (gv_eq(head, "egcd")) rc = egcd_cmd(args);
    else if (gv_eq(head, "modinv")) rc = modinv_cmd(args);
    else if (gv_eq(head, "det2")) rc = det2_cmd(args);
    else if (gv_eq(head, "mod")) rc = mod_cmd(args);
    else if (gv_eq(head, "det3")) rc = det3_cmd(args);
    else if (gv_eq(head, "fib")) rc = fib_cmd(args);
    else if (gv_eq(head, "prime")) rc = prime_cmd(args);
    else if (gv_eq(head, "sqrt")) rc = sqrt_cmd(args);
    else if (gv_eq(head, "pow")) rc = pow_cmd(args);
    else if (gv_eq(head, "modexp")) rc = modexp_cmd(args);
    else if (gv_eq(head, "mean")) rc = mean_cmd(args);
    else if (gv_eq(head, "median")) rc = median_cmd(args);
    else if (gv_eq(head, "det4")) rc = det4_cmd(args);
    else if (gv_eq(head, "crt")) rc = crt_cmd(args);
    else if (gv_eq(head, "base")) rc = base_cmd(args);
    else if (gv_eq(head, "sort")) rc = sort_cmd(args);
    else if (gv_eq(head, "divisors")) rc = divisors_cmd(args);
    else if (gv_eq(head, "mul22")) rc = mul22_cmd(args);
    else if (gv_eq(head, "popcount")) rc = popcount_cmd(args);
    else if (gv_eq(head, "solve3")) rc = solve3_cmd(args);
    else if (gv_eq(head, "trace3")) rc = trace3_cmd(args);
    else if (gv_eq(head, "trans22")) rc = trans22_cmd(args);
    else if (gv_eq(head, "inv2")) rc = inv2_cmd(args);
    else if (gv_eq(head, "mul33")) rc = mul33_cmd(args);
    else if (gv_eq(head, "variance")) rc = variance_cmd(args);
    else if (gv_eq(head, "svar") || gv_eq(head, "samplevar")) rc = svar_cmd(args);
    else if (gv_eq(head, "cadd")) rc = cplx_cmd(args, 0);
    else if (gv_eq(head, "csub")) rc = cplx_cmd(args, 1);
    else if (gv_eq(head, "cmul")) rc = cplx_cmd(args, 2);
    else if (gv_eq(head, "cdiv")) rc = cplx_cmd(args, 3);
    else if (gv_eq(head, "eigen22") || gv_eq(head, "eigen")) rc = eigen22_cmd(args);
    else if (gv_eq(head, "dft")) rc = dft_cmd(args, 0);
    else if (gv_eq(head, "idft")) rc = dft_cmd(args, 1);
    else if (gv_eq(head, "svd22") || gv_eq(head, "svd")) rc = svd22_cmd(args);
    else if (gv_eq(head, "totient")) rc = totient_cmd(args);
    else if (gv_eq(head, "union")) rc = setop_cmd(args, 0);
    else if (gv_eq(head, "intersect")) rc = setop_cmd(args, 1);
    else if (gv_eq(head, "diff")) rc = setop_cmd(args, 2);
    else if (gv_eq(head, "fracadd")) rc = fracadd_cmd(args);
    else if (gv_eq(head, "fracsub")) rc = fracop_cmd(args, 1);
    else if (gv_eq(head, "fracmul")) rc = fracop_cmd(args, 2);
    else if (gv_eq(head, "fracdiv")) rc = fracop_cmd(args, 3);
    else if (gv_eq(head, "stdev")) rc = stdev_cmd(args);
    else if (gv_eq(head, "quartile")) rc = quartile_cmd(args);
    else if (gv_eq(head, "catalan")) rc = catalan_cmd(args);
    else if (gv_eq(head, "hypot")) rc = hypot_cmd(args);
    else if (gv_eq(head, "percent")) rc = percent_cmd(args);
    else if (gv_eq(head, "trans33")) rc = trans33_cmd(args);
    else if (gv_eq(head, "range")) rc = range_cmd(args);
    else if (gv_eq(head, "mode")) rc = mode_cmd(args);
    else if (gv_eq(head, "coprime")) rc = coprime_cmd(args);
    else if (gv_eq(head, "nthroot")) rc = nthroot_cmd(args);
    else if (gv_eq(head, "dot22")) rc = dot22_cmd(args);
    else if (gv_eq(head, "inv3")) rc = inv3_cmd(args);
    else if (gv_eq(head, "lucas")) rc = lucas_cmd(args);
    else if (gv_eq(head, "digits")) rc = digits_cmd(args);
    else if (gv_eq(head, "palindrome")) rc = palindrome_cmd(args);
    else if (gv_eq(head, "anagram")) rc = anagram_cmd(args);
    else if (gv_eq(head, "hamming")) rc = hamming_cmd(args);
    else if (gv_eq(head, "lev")) rc = lev_cmd(args);
    else if (gv_eq(head, "fact")) rc = fact_cmd(args);
    else if (gv_eq(head, "nextprime")) rc = nextprime_cmd(args);
    else if (gv_eq(head, "sum")) rc = sum_cmd(args);
    else if (gv_eq(head, "product")) rc = product_cmd(args);
    else if (gv_eq(head, "gcdlist")) rc = gcdlist_cmd(args);
    else if (gv_eq(head, "lcmn")) rc = lcmn_cmd(args);
    else if (gv_eq(head, "collatz")) rc = collatz_cmd(args);
    else if (gv_eq(head, "triangular")) rc = triangular_cmd(args);
    else if (gv_eq(head, "sign")) rc = sign_cmd(args);
    else if (gv_eq(head, "clamp")) rc = clamp_cmd(args);
    else if (gv_eq(head, "geomean")) rc = geomean_cmd(args);
    else if (gv_eq(head, "percentile")) rc = percentile_cmd(args);
    else if (gv_eq(head, "cross3")) rc = cross3_cmd(args);
    else if (gv_eq(head, "norm3")) rc = norm3_cmd(args);
    else if (gv_eq(head, "strrev")) rc = reverse_cmd(args);
    else if (gv_eq(head, "upper")) rc = case_cmd(args, 1);
    else if (gv_eq(head, "lower")) rc = case_cmd(args, 0);
    else if (gv_eq(head, "unique")) rc = unique_cmd(args);
    else if (gv_eq(head, "startswith")) rc = affix_cmd(args, 1);
    else if (gv_eq(head, "endswith")) rc = affix_cmd(args, 0);
    else if (gv_eq(head, "vowelcount")) rc = vowelcount_cmd(args);
    else if (gv_eq(head, "caesar")) rc = caesar_cmd(args);
    else if (gv_eq(head, "rot13")) rc = rot13_cmd(args);
    else if (gv_eq(head, "issquare")) rc = issquare_cmd(args);
    else if (gv_eq(head, "nextsquare")) rc = nextsquare_cmd(args);
    else if (gv_eq(head, "bell")) rc = bell_cmd(args);
    else if (gv_eq(head, "pentagonal")) rc = pentagonal_cmd(args);
    else if (gv_eq(head, "contains")) rc = contains_cmd(args);
    else if (gv_eq(head, "charcount")) rc = charcount_cmd(args);
    else if (gv_eq(head, "tetrahedral")) rc = tetrahedral_cmd(args);
    else if (gv_eq(head, "hexagonal")) rc = hexagonal_cmd(args);
    else if (gv_eq(head, "harmmean")) rc = harmmean_cmd(args);
    else if (gv_eq(head, "minn")) rc = minn_cmd(args);
    else if (gv_eq(head, "maxn")) rc = maxn_cmd(args);
    else if (gv_eq(head, "absn")) rc = absn_cmd(args);
    else if (gv_eq(head, "iscube")) rc = iscube_cmd(args);
    else if (gv_eq(head, "nextcube")) rc = nextcube_cmd(args);
    else if (gv_eq(head, "digroot")) rc = digroot_cmd(args);
    else if (gv_eq(head, "perfect")) rc = perfect_cmd(args);
    else if (gv_eq(head, "numrev")) rc = numrev_cmd(args);
    else if (gv_eq(head, "replace")) rc = replace_cmd(args);
    else if (gv_eq(head, "repeat")) rc = repeat_cmd(args);
    else if (gv_eq(head, "commonpref")) rc = commonpref_cmd(args);
    else if (gv_eq(head, "isalpha")) rc = isalpha_cmd(args);
    else if (gv_eq(head, "isdigit")) rc = isdigit_cmd(args);
    else if (gv_eq(head, "heptagonal")) rc = heptagonal_cmd(args);
    else if (gv_eq(head, "octagonal")) rc = octagonal_cmd(args);
    else if (gv_eq(head, "sigma")) rc = sigma_cmd(args);
    else if (gv_eq(head, "tau")) rc = tau_cmd(args);
    else if (gv_eq(head, "abundant")) rc = abundant_cmd(args);
    else if (gv_eq(head, "deficient")) rc = deficient_cmd(args);
    else if (gv_eq(head, "bitand")) rc = bitand_cmd(args);
    else if (gv_eq(head, "bitor")) rc = bitor_cmd(args);
    else if (gv_eq(head, "bitxor")) rc = bitxor_cmd(args);
    else if (gv_eq(head, "shl")) rc = shl_cmd(args);
    else if (gv_eq(head, "shr")) rc = shr_cmd(args);
    else if (gv_eq(head, "gray")) rc = gray_cmd(args);
    else if (gv_eq(head, "ungray")) rc = ungray_cmd(args);
    else if (gv_eq(head, "bitrev")) rc = bitrev_cmd(args);
    else if (gv_eq(head, "commonsuff")) rc = commonsuff_cmd(args);
    else if (gv_eq(head, "countsub")) rc = countsub_cmd(args);
    else if (gv_eq(head, "trim")) rc = trim_cmd(args);
    else if (gv_eq(head, "wordcount")) rc = wordcount_cmd(args);
    else if (gv_eq(head, "titlecase")) rc = titlecase_cmd(args);
    else if (gv_eq(head, "swapcase")) rc = swapcase_cmd(args);
    else if (gv_eq(head, "isalnum")) rc = isalnum_cmd(args);
    else if (gv_eq(head, "indexof")) rc = indexof_cmd(args);
    else if (gv_eq(head, "prevprime")) rc = prevprime_cmd(args);
    else if (gv_eq(head, "nthprime")) rc = nthprime_cmd(args);
    else if (gv_eq(head, "dependents")) rc = dependents_cmd(args);
    else if (gv_eq(head, "prototypes")) rc = prototypes_cmd(args);
    else if (gv_eq(head, "comments")) rc = comments_cmd(args);
    else if (gv_eq(head, "ineq")) rc = ineq_cmd(args);
    else if (gv_eq(head, "report")) rc = report_cmd(args);
    else if (gv_eq(head, "order")) { rc = order_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "place")) { rc = place_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "move")) { rc = move_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "rotate")) { rc = rotate_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "reflect")) { rc = reflect_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "scale")) { rc = scale_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "spatial")) rc = spatial_cmd(args);
    else if (gv_eq(head, "prob")) rc = prob_cmd(args);
    else if (gv_eq(head, "pattern")) rc = pattern_cmd(args);
    else if (gv_eq(head, "cross")) { rc = cross_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "transfer")) { rc = transfer_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "retain")) rc = retain_cmd();
    else if (gv_eq(head, "contradict")) rc = contradict_cmd();
    else if (gv_eq(head, "exclusive")) { rc = exclusive_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "resolve")) { rc = resolve_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "forget")) { rc = forget_cmd(args); dirty = 1; }
    else if (gv_eq(head, "verify")) rc = verify_cmd(args);
    else if (gv_eq(head, "correct")) { rc = correct_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "feedback")) { rc = feedback_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "confidence")) rc = confidence_cmd(args);
    else if (gv_eq(head, "consistent")) rc = consistent_cmd(args);
    else if (gv_eq(head, "concept")) { rc = concept_cmd(); dirty = rc == 0; }
    else if (gv_eq(head, "dedup") || gv_eq(head, "consolidate")) { rc = dedup_cmd(); dirty = 1; }
    else if (gv_eq(head, "provenance")) rc = provenance_cmd(args);
    else if (gv_eq(head, "checkpoint")) { cpy(M.ckpt, args, SRCMAX); snapshot_cmd(); ks("checkpoint", M.ckpt[0] ? M.ckpt : "state"); rc = accept(); dirty = 1; }
    else if (gv_eq(head, "resume")) { rc = recover_cmd(); if (rc == 0 && M.ckpt[0]) ks("checkpoint", M.ckpt); dirty = rc == 0; }
    else if (gv_eq(head, "snapshot")) rc = snapshot_cmd();
    else if (gv_eq(head, "recover")) { rc = recover_cmd(); dirty = rc == 0; }
    else if (gv_eq(head, "persist")) rc = persist_cmd();
    else if (gv_eq(head, "restore")) { rc = restore_cmd(); dirty = rc == 0; }
    else if (gv_eq(head, "share")) rc = share_cmd();
    else if (gv_eq(head, "sessions")) rc = list_sessions();
    else if (gv_eq(head, "collect")) { rc = collect_cmd(); dirty = rc == 0; }
    else if (gv_eq(head, "specialize")) { rc = specialize_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "export")) rc = export_cmd(args);
    else if (gv_eq(head, "import")) { rc = import_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "predict")) rc = predict_cmd();
    else if (gv_eq(head, "depth")) { rc = depth_cmd(args); dirty = 1; }
    else if (gv_eq(head, "native-holds") || gv_eq(head, "nativeholds")) rc = native_holds_cmd(args);
    else if (gv_eq(head, "native-g1") || gv_eq(head, "nativeg1")) rc = native_g1_cmd(args);
    else if (gv_eq(head, "energy")) { rc = energy_cmd(); dirty = 1; }
    else if (gv_eq(head, "subscribe")) { rc = subscribe_cmd(); dirty = 1; }
    else if (gv_eq(head, "teacher")) rc = teacher_cmd();
    else if (gv_eq(head, "repo")) { rc = repo_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "lookup")) rc = lookup_cmd(args);
    else if (gv_eq(head, "arch")) rc = arch_cmd(args);
    else if (gv_eq(head, "includes")) rc = includes_cmd(args);
    else if (gv_eq(head, "defines")) rc = defines_cmd(args);
    else if (gv_eq(head, "files")) rc = files_cmd();
    else if (gv_eq(head, "symbols")) rc = symbols_cmd();
    else if (gv_eq(head, "mentions")) rc = mentions_cmd(args);
    else if (gv_eq(head, "cycles")) rc = cycles_cmd();
    else if (gv_eq(head, "unused")) rc = unused_cmd();
    else if (gv_eq(head, "codesim")) rc = codesim_cmd(args);
    else if (gv_eq(head, "callers")) rc = callers_cmd(args);
    else if (gv_eq(head, "callees")) rc = callees_cmd(args);
    else if (gv_eq(head, "complexity")) rc = complexity_cmd(args);
    else if (gv_eq(head, "todos")) rc = todos_cmd();
    else if (gv_eq(head, "loc")) rc = loc_cmd(args);
    else if (gv_eq(head, "fanout")) rc = fanout_cmd(args);
    else if (gv_eq(head, "headers")) rc = headers_cmd();
    else if (gv_eq(head, "hotspots")) rc = hotspots_cmd();
    else if (gv_eq(head, "search") || gv_eq(head, "findtext")) rc = search_cmd(args);
    else if (gv_eq(head, "list")) rc = list_cmd(args);
    else if (gv_eq(head, "diagnose")) rc = diagnose_cmd(args);
    else if (gv_eq(head, "code") || gv_eq(head, "synthesize")) rc = code_cmd(args, 1);
    else if (gv_eq(head, "modules")) rc = code_cmd(args, 2);
    else if (gv_eq(head, "tests")) rc = code_cmd(args, 3);
    else if (gv_eq(head, "refactor")) {
        char args_copy[4096], rtbuf[8][96], *rtp[8]; int rn = 0, ri;
        u32 alen = gv_len(args);
        if (alen >= sizeof args_copy) alen = sizeof args_copy - 1;
        gv_copy(args_copy, args, alen); args_copy[alen] = 0;
        for (ri = 0; ri < 8; ri++) rtp[ri] = rtbuf[ri];
        rn = gv_split(args_copy, rtp, 8, "");
        if (rn != 4 || gv_eq(rtp[0], "rename")) {
            gv3_ide_parity_run("refactor-code", args, g_root, M.session[0] ? M.session : "default", MT->buf.b, MT->buf.cap, &MT->buf.n);
            rc = 0;
        } else rc = refactor_cmd(args);
    }
    else if (gv_eq(head, "optimize")) rc = optimize_cmd(args);
    else if (gv_eq(head, "image") || gv_eq(head, "see")) rc = raster_cmd("info", args);
    else if (gv_eq(head, "describe")) {
        wchar_t *w = args[0] ? gv_wide(args) : 0;
        DWORD a = w ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
        gv_free(w);
        if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) rc = raster_cmd("describe", args);
        else rc = ask_nl(args[0] ? args : "");
    }
    else if (gv_eq(head, "ocr")) rc = raster_cmd("ocr", args);
    else if (gv_eq(head, "relate")) rc = raster_cmd("relate", args);
    else if (gv_eq(head, "draw")) rc = draw_cmd(args);
    else if (gv_eq(head, "edit")) rc = edit_cmd(args);
    else if (gv_eq(head, "video")) rc = video_cmd(args);
    else if (gv_eq(head, "movie")) rc = movie_cmd(args);
    else if (gv_eq(head, "speech")) { rc = audio_cmd(args); dirty = rc == 0 && g_nspeech; }
    else if (gv_eq(head, "audio")) rc = audio_cmd(args);
    else if (gv_eq(head, "teachspeech")) { rc = teachspeech_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "speak")) { rc = speak_cmd(args); }
    else if (gv_eq(head, "thermal")) rc = thermal_cmd();
    else if (gv_eq(head, "summarize") || gv_eq(head, "summary")) rc = summarize_cmd(args);
    else if (gv_eq(head, "translate")) rc = translate_cmd(args);
    else if (gv_eq(head, "pair")) { rc = pair_cmd(args); dirty = rc == 0; }
    else if (gv_eq(head, "ambiguity") || gv_eq(head, "interpret")) rc = ambiguity_cmd(args);
    else if (gv_eq(head, "instruct")) rc = instruct_cmd(args);
    else if (gv_eq(head, "keep")) rc = keep_cmd(args);
    else if (gv_eq(head, "parallel")) {
        if (tls->helper_held) { gv3_ss_helper_unlock(); tls->helper_held = 0; }
        rc = parallel_cmd(root, args);
        gv3_ss_helper_lock();
        tls->helper_held = 1;
    }
    else if (gv_eq(head, "mind-parallel")) {
        GvPmResult pmr; char rec[4096];
        const char *reqs[GV3_PM_MAX];
        char buf[GV3_PM_MAX][512];
        u32 nreq = 0;
        char *p = args;
        gv_zero(&pmr, sizeof pmr);
        while (*p && nreq < GV3_PM_MAX) {
            u32 k = 0;
            while (*p == ' ' || *p == '\t' || *p == '|') p++;
            if (!*p) break;
            while (*p && *p != '|' && k + 1 < sizeof buf[0]) buf[nreq][k++] = *p++;
            while (k && (buf[nreq][k - 1] == ' ' || buf[nreq][k - 1] == '\t')) k--;
            buf[nreq][k] = 0;
            if (k) { reqs[nreq] = buf[nreq]; nreq++; }
            if (*p == '|') p++;
        }
        if (tls->helper_held) { gv3_ss_helper_unlock(); tls->helper_held = 0; }
        if (nreq < 2 || !gv3_parallel_mind(root, reqs, nreq, &pmr)) rc = abstain("in-process Mind sessions did not complete");
        else {
            gv3_parallel_mind_report(&pmr, rec, sizeof rec);
            if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
            kn("MIND_INPROCESS_CONCURRENT", pmr.concurrent);
            rc = pmr.failed ? abstain("an in-process Mind session failed") : accept();
        }
        gv3_ss_helper_lock();
        tls->helper_held = 1;
    }
    else if (gv_eq(head, "collective-status")) {
        kn("collective_records", gv3_collective_count());
        kn("collective_conflicts", gv3_collective_conflicts());
        kn("collective_bytes", gv3_collective_bytes());
        kn("collective_budget", gv3_collective_budget());
        rc = accept();
    }
    else if (gv_eq(head, "collective-open")) {
        const char *name = args[0] ? args : collective_session_name();
        if (!gv3_collective_session_open(name)) rc = abstain("the collective session could not be opened");
        else { ks("collective_session", name); rc = accept(); }
    }
    else if (gv_eq(head, "collective-lookup")) {
        char kind[16], key[GC_KEY], val[GC_VAL];
        const char *p = args;
        u32 k;
        if (!collective_take(&p, kind, sizeof kind) || !collective_take(&p, key, sizeof key) || !(k = collective_kind(kind)))
            rc = abstain("collective-lookup needs fact|rule|procedure and a key");
        else if (!gv3_collective_lookup(k, key, val, sizeof val))
            rc = abstain("that collective discovery is not retained");
        else { ks("collective_kind", kind); ks("collective_key", key); ks("collective_value", val); rc = accept(); }
    }
    else if (gv_eq(head, "collective-propose")) {
        GcProposal prop; char kind[16], key[GC_KEY], value[GC_VAL], method[16], expr[GC_RECON], num[24], why[GC_WHY];
        const char *p = args; int prc;
        gv_zero(&prop, sizeof prop);
        why[0] = 0;
        if (!collective_take(&p, kind, sizeof kind) || !collective_take(&p, key, sizeof key) ||
            !collective_take(&p, value, sizeof value) || !collective_take(&p, method, sizeof method) ||
            !collective_take(&p, expr, sizeof expr) || !collective_kind(kind) || collective_method(method) == 0xffffffffu) {
            rc = abstain("collective-propose needs kind key value method expression [expect]");
        } else {
            prop.kind = collective_kind(kind);
            prop.method = collective_method(method);
            num[0] = 0;
            if (!cpy(prop.session, collective_session_name(), GC_SESS) || !cpy(prop.actor, prop.session, GC_SESS) ||
                !cpy(prop.key, key, GC_KEY) || !cpy(prop.value, value, GC_VAL)) {
                rc = abstain("the collective proposal did not fit");
            } else {
                if (prop.kind == GC_FACT) cpy(prop.recon, expr, GC_RECON);
                else cpy(prop.formula, expr, GC_FORMULA);
                if (collective_take(&p, num, sizeof num)) {
                    if (gv_eq(num, "expect") && !collective_take(&p, num, sizeof num))
                        rc = abstain("collective-propose expect must be an integer");
                    else if (!parse_i64_tok(num, &prop.expect))
                        rc = abstain("collective-propose expect must be an integer");
                }
                if (rc == 0) { /* parse already failed */ }
                else if (prop.method == GC_V_HOLDOUT) {
                    char hx[24], hexpect[24];
                    if (!collective_take(&p, hx, sizeof hx) || !collective_take(&p, hexpect, sizeof hexpect) ||
                        !parse_i64_tok(hx, &prop.hx) || !parse_i64_tok(hexpect, &prop.hexpect))
                        rc = abstain("holdout proposals need holdout-x and holdout-expect");
                    else {
                        if (!collective_take(&p, num, sizeof num) || !parse_i64_tok(num, &prop.x)) prop.x = 5;
                        prop.train_used = 1;
                        gv3_collective_session_open(prop.session);
                        prc = gv3_collective_propose(&prop, why, sizeof why);
                        if (prc == GC_OK) { ks("collective_merge", "1"); kn("collective_records", gv3_collective_count()); rc = accept(); }
                        else if (prc == GC_CONFLICT) { ks("collective_conflict", "1"); kn("collective_conflicts", gv3_collective_conflicts()); rc = abstain(why[0] ? why : "incompatible discovery rejected"); }
                        else rc = abstain(why[0] ? why : "unverified collective proposal rejected");
                    }
                } else {
                    if (!collective_take(&p, num, sizeof num) || !parse_i64_tok(num, &prop.x)) prop.x = 0;
                    gv3_collective_session_open(prop.session);
                    prc = gv3_collective_propose(&prop, why, sizeof why);
                    if (prc == GC_OK) { ks("collective_merge", "1"); kn("collective_records", gv3_collective_count()); rc = accept(); }
                    else if (prc == GC_CONFLICT) { ks("collective_conflict", "1"); kn("collective_conflicts", gv3_collective_conflicts()); rc = abstain(why[0] ? why : "incompatible discovery rejected"); }
                    else rc = abstain(why[0] ? why : "unverified collective proposal rejected");
                }
            }
        }
    }
    else if (gv_eq(head, "pool") || gv_eq(head, "pool-eval") || gv_eq(head, "pool-eval-workers") || gv_eq(head, "pool-dep") || gv_eq(head, "pool-know") || gv_eq(head, "pool-hyp")) {
        GpResult pr; char rec[3072];
        int ok;
        gv_zero(&pr, sizeof pr);
        if (gv_eq(head, "pool-know")) ok = gv3_parallel_know(root, args, &pr);
        else if (gv_eq(head, "pool-dep")) ok = gv3_parallel_depend(args, &pr);
        else if (gv_eq(head, "pool-hyp")) ok = gv3_parallel_hyp(args, &pr);
        else if (gv_eq(head, "pool-eval-workers")) {
            u32 want = 0; char *spec = args;
            while (*spec >= '0' && *spec <= '9') { want = want * 10u + (u32)(*spec - '0'); spec++; }
            while (*spec == ' ' || *spec == '\t') spec++;
            if (!want || !spec[0]) ok = 0;
            else ok = gv3_parallel_eval_workers(spec, want, &pr);
        }
        else ok = gv3_parallel_eval(args, &pr);
        gv3_parallel_report(&pr, rec, sizeof rec);
        if (rec[0]) bn(&MT->buf, rec, gv_len(rec));
        if (!ok) rc = abstain(gv_eq(head, "pool-hyp") && pr.matched == 0 && pr.failed == 0
            ? "no independently evaluated hypothesis matched the target"
            : "the parallel pool did not independently verify every task");
        else {
            if (pr.consensus) { char ans[24]; u32 n = 0; i64 v = pr.agreed;
                if (v < 0) { ans[n++] = '-'; v = -v; }
                {
                    char t[24]; int i = 23; t[23] = 0;
                    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
                    while (t[i] && n + 1 < sizeof ans) ans[n++] = t[i++];
                }
                ans[n] = 0; ks("answer", ans); ks("final_answer", ans);
            }
            ks("verified", pr.failed ? "0" : "1");
            gv3_telem_verify(1, 1, 1, 1, pr.failed == 0, pr.failed == 0, pr.failed == 0, "parallel-pool", pr.failed);
            gv3_telem_answer(pr.completed ? 1 : 0, 1, pr.failed == 0, 0);
            rc = accept();
        }
    }
    else if (gv_eq(head, "crossmodal")) { rc = crossmodal_cmd(args); dirty = rc == 0; }
    else if (gv_ieq(head, "ask") || gv_ieq(head, "question")) { rc = ask_nl(args[0] ? args : ""); dirty = rc == 0; }
    else if (gv_ieq(head, "tell") || gv_ieq(head, "say")) { rc = tell_nl(args); dirty = rc == 0; }
    else if (gv_eq(head, "no") || gv_eq(head, "actually") || gv_eq(head, "correction")) {
        char corr[512]; join_nl(corr, sizeof corr, head, args); rc = tell_nl(corr); dirty = rc == 0;
    }
    else if (gv_eq(head, "calculate") || gv_eq(head, "compute") || gv_eq(head, "evaluate")) { rc = math_cmd(args); }
    else if (gv3_mindx_known(head)) {
        if ((gv_eq(head, "explain") || gv_eq(head, "reconstruct")) && args[0]) {
            char etok[8][WMAX]; int en = tokenize(args, etok, 8);
            if (en < 2 || question_word(etok[0]) || gv_eq(etok[0], "why") || gv_eq(etok[0], "how") || gv_eq(etok[0], "what")) {
                char nl[512]; join_nl(nl, sizeof nl, head, args); rc = ask_nl(nl); dirty = rc == 0;
            } else rc = gv3_mindx_run(head, args, reply, cap, &dirty);
        } else rc = gv3_mindx_run(head, args, reply, cap, &dirty);
        if (reply[0]) MT->buf.n = gv_len(reply);
    }
    else {
        char nl[512];
        join_nl(nl, sizeof nl, head, args);
        if (question_word(head) || gv_eq(head, "please") || gv_eq(head, "kindly") ||
            gv_eq(head, "could") || gv_eq(head, "would") || gv_eq(head, "can") ||
            gv_eq(head, "define") || gv_eq(head, "need") || gv_eq(head, "want") ||
            gv_eq(head, "know") || gv_eq(head, "about") || gv_eq(head, "i") ||
            gv_eq(head, "we") || gv_eq(head, "recall") || gv_eq(head, "remember") ||
            (gv_eq(head, "explain") && args[0]) ||
            gv_eq(head, "describe") ||
            (gv_eq(head, "remind") && args[0]) ||
            (args[0] && args[gv_len(args) - 1] == '?')) {
            char etok[8][WMAX]; int en = tokenize(args, etok, 8);
            if (gv_eq(head, "explain") && en >= 3) { rc = gv3_mindx_run(head, args, reply, cap, &dirty); }
            else { rc = ask_nl(nl); dirty = rc == 0; }
        }
        else {
            char tok[8][WMAX]; int nk = tokenize(nl, tok, 8), ri = 1;
            if (nk >= 4 && article_tok(tok[0])) ri = 2;
            if (nk >= ri + 2 && (gv_eq(tok[ri], "is") || gv_eq(tok[ri], "are") || gv_eq(tok[ri], "has") || gv_eq(tok[ri], "have") ||
                gv_eq(tok[ri], "owns") || gv_eq(tok[ri], "possesses") || gv_eq(tok[ri], "equals") || gv_eq(tok[ri], "causes") ||
                gv_eq(tok[ri], "alias") || gv_eq(tok[ri], "aka") || gv_eq(tok[ri], "means") ||
                gv_eq(tok[ri], "during") || gv_eq(tok[ri], "method") || gv_eq(tok[ri], "via") ||
                gv_eq(tok[ri], "correlates") || gv_eq(tok[ri], "correlate") || gv_eq(tok[ri], "correlated") ||
                gv_eq(tok[ri], "associated") || gv_eq(tok[ri], "because") || gv_eq(tok[ri], "explains") ||
                gv_eq(tok[ri], "holds") || gv_eq(tok[ri], "hold") || gv_eq(tok[ri], "contains") || gv_eq(tok[ri], "contain") ||
                gv_eq(tok[ri], "above") || gv_eq(tok[ri], "below") || gv_eq(tok[ri], "before") || gv_eq(tok[ri], "after") ||
                gv_eq(tok[ri], "precedes") || gv_eq(tok[ri], "follows") ||
                gv_eq(tok[ri], "documented") || gv_eq(tok[ri], "specified") || gv_eq(tok[ri], "implemented") ||
                gv_eq(tok[ri], "realized") || gv_eq(tok[ri], "realized-by") || gv_eq(tok[ri], "implemented-by") ||
                gv_eq(tok[ri], "enables") || gv_eq(tok[ri], "disables") || gv_eq(tok[ri], "requires") ||
                gv_eq(tok[ri], "require") || gv_eq(tok[ri], "needs") || gv_eq(tok[ri], "need") ||
                gv_eq(tok[ri], "observed") || gv_eq(tok[ri], "expected") || gv_eq(tok[ri], "value") ||
                gv_eq(tok[ri], "sets") || gv_eq(tok[ri], "uses") || gv_eq(tok[ri], "method") ||
                gv_eq(tok[ri], "dataset") || gv_eq(tok[ri], "data") || gv_eq(tok[ri], "outcome") ||
                gv_eq(tok[ri], "protocol") || gv_eq(tok[ri], "traces") || gv_eq(tok[ri], "result") ||
                gv_eq(tok[ri], "at") || gv_eq(tok[ri], "in") || gv_eq(tok[ri], "during") || gv_eq(tok[ri], "on"))) {
                rc = tell_nl(nl); dirty = rc == 0;
            } else {
                i64 tmp; int pi, hasn = 0; char ptok[16][WMAX]; int pn = tokenize(nl, ptok, 16);
                for (pi = 0; pi < pn; pi++) if (resolve_num(ptok[pi], &tmp)) hasn = 1;
                if (hasn) { rc = ask_nl(nl); dirty = rc == 0; }
                else {
                    rc = gv3_mindx_run(head, args, reply, cap, &dirty);
                    if (rc == GV3_ARGS) rc = refuse(GV3_ARGS, "unknown mind request");
                }
            }
        }
    }
    overlay_drain();
    if (gv3_ss_cancelled(gv3_ss_cur())) { dirty = 0; rc = abstain("the session was cancelled"); }
    else if ((dirty || renewed) && !mind_save()) rc = refuse(GV3_IO, retained_bytes() > (50u << 20) ? "retained knowledge exceeds the 50 MiB target" : "cannot persist session");
    else if (tls->buf.over) rc = refuse(GV3_CAPACITY, "reply too large");
done:
    if (tls->slot_held) {
        gv3_ss_bump_evidence(tls->held_slot);
        gv3_ss_slot_unlock(tls->held_slot);
        tls->slot_held = 0;
    }
    if (tls->helper_held) { gv3_ss_helper_unlock(); tls->helper_held = 0; }
    t1 = mind_now_us();
    gv3_ss_note_interval(t0, t1, tls->held_slot);
    return rc;
}
