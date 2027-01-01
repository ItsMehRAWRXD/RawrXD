/* Product CLI glue for Genesis inference controls. Kernel32 only. */
#include "gv3.h"
#include "gv3_ctrl.h"

static Gv3Ctrl g_ctrl;
static int g_ready;
static int g_any_set;
int g_Gv3HopLimit = 2;

static void ensure(void) {
    if (!g_ready) {
        gv3_ctrl_defaults(&g_ctrl);
        g_ready = 1;
    }
}

static int weq(const unsigned short *w, const char *a) {
    u32 i = 0;
    if (!w || !a) return 0;
    while (a[i] && w[i] == (unsigned short)(unsigned char)a[i]) i++;
    return a[i] == 0 && w[i] == 0;
}

static int needs_value(const unsigned short *flag) {
    return weq(flag, "--reasoning") || weq(flag, "--max-hops") || weq(flag, "--max-steps") ||
           weq(flag, "--max-context") || weq(flag, "--max-output") || weq(flag, "--retrieval-k") ||
           weq(flag, "--temperature") || weq(flag, "--top-k") || weq(flag, "--top-p") ||
           weq(flag, "--seed");
}

static int parse_u32(const char *s, gv3c_u32 *out) {
    gv3c_u32 v = 0;
    if (!s || !s[0] || !out) return 0;
    while (*s) {
        if (*s < '0' || *s > '9') return 0;
        if (v > 429496729u) return 0;
        v = v * 10u + (gv3c_u32)(*s - '0');
        s++;
    }
    *out = v;
    return 1;
}

static int parse_u64(const char *s, gv3c_u64 *out) {
    gv3c_u64 v = 0;
    if (!s || !s[0] || !out) return 0;
    while (*s) {
        if (*s < '0' || *s > '9') return 0;
        if (v > 1844674407370955161ull) return 0;
        v = v * 10ull + (gv3c_u64)(*s - '0');
        s++;
    }
    *out = v;
    return 1;
}

static int parse_milli(const char *s, gv3c_u32 *out) {
    gv3c_u32 whole = 0, frac = 0, fd = 0;
    if (!s || !s[0] || !out) return 0;
    while (*s && *s != '.') {
        if (*s < '0' || *s > '9') return 0;
        whole = whole * 10u + (gv3c_u32)(*s - '0');
        s++;
    }
    if (*s == '.') {
        s++;
        while (*s && fd < 3) {
            if (*s < '0' || *s > '9') return 0;
            frac = frac * 10u + (gv3c_u32)(*s - '0');
            fd++;
            s++;
        }
        if (*s) return 0;
        while (fd < 3) { frac *= 10u; fd++; }
    }
    *out = whole * 1000u + frac;
    return 1;
}

int Gv3_CtrlTryW(const unsigned short *flag, const unsigned short *next, int has_next) {
    char *v = 0;
    gv3c_u32 u = 0;
    gv3c_u64 q = 0;
    const char *err = 0;
    if (!flag || !needs_value(flag)) return 0;
    if (!has_next || !next) return -1;
    ensure();
    v = gv_utf8((const wchar_t *)next);
    if (!v) return -1;
    if (weq(flag, "--reasoning")) {
        if (gv3_ctrl_apply_reason(&g_ctrl, v, &err) != GV3C_OK) { gv_free(v); return -1; }
    } else if (weq(flag, "--max-hops")) {
        if (!parse_u32(v, &u) || u < 1 || u > GV3C_HOP_MAX) { gv_free(v); return -1; }
        g_ctrl.max_hops = u; g_ctrl.hops_set = 1;
    } else if (weq(flag, "--max-steps")) {
        if (!parse_u32(v, &u) || u < 1 || u > GV3C_STEP_MAX) { gv_free(v); return -1; }
        g_ctrl.max_steps = u; g_ctrl.steps_set = 1;
    } else if (weq(flag, "--max-context")) {
        if (!parse_u32(v, &u) || u < 1 || u > GV3C_CTX_MAX) { gv_free(v); return -1; }
        g_ctrl.max_context = u; g_ctrl.context_set = 1;
    } else if (weq(flag, "--max-output")) {
        if (!parse_u32(v, &u) || u < 1 || u > GV3C_OUT_MAX) { gv_free(v); return -1; }
        g_ctrl.max_output = u; g_ctrl.output_set = 1;
    } else if (weq(flag, "--retrieval-k")) {
        if (!parse_u32(v, &u) || u < 1 || u > GV3C_K_MAX) { gv_free(v); return -1; }
        g_ctrl.retrieval_k = u; g_ctrl.k_set = 1;
    } else if (weq(flag, "--temperature")) {
        if (!parse_milli(v, &u) || u > 100000u) { gv_free(v); return -1; }
        g_ctrl.temperature_milli = u; g_ctrl.temp_set = 1;
    } else if (weq(flag, "--top-k")) {
        if (!parse_u32(v, &u) || u < 1 || u > GV3C_CAND_MAX) { gv_free(v); return -1; }
        g_ctrl.top_k = u; g_ctrl.topk_set = 1;
    } else if (weq(flag, "--top-p")) {
        if (!parse_milli(v, &u) || u == 0 || u > 1000u) { gv_free(v); return -1; }
        g_ctrl.top_p_milli = u; g_ctrl.topp_set = 1;
    } else if (weq(flag, "--seed")) {
        if (!parse_u64(v, &q)) { gv_free(v); return -1; }
        g_ctrl.seed = q; g_ctrl.seed_set = 1;
    } else {
        gv_free(v);
        return 0;
    }
    gv_free(v);
    g_any_set = 1;
    Gv3_CtrlHopLimit();
    return 2;
}

int Gv3_CtrlHopLimit(void) {
    ensure();
    if (g_ctrl.hops_set || g_ctrl.reasoning_set) {
        if (g_ctrl.max_hops < 1) g_Gv3HopLimit = 1;
        else g_Gv3HopLimit = (int)g_ctrl.max_hops;
    } else {
        g_Gv3HopLimit = 2;
    }
    return g_Gv3HopLimit;
}

void Gv3_CtrlPrint(void) {
    ensure();
    Gv3_CtrlHopLimit();
    gv_puts("THINK_MODE=");
    gv_puts(gv3_ctrl_reason_name(g_ctrl.reasoning));
    gv_puts("\r\n");
    gv_kv("MAX_HOPS", (u64)Gv3_CtrlHopLimit());
    gv_kv("MAX_STEPS", g_ctrl.max_steps);
    gv_kv("CTRL_SEED", g_ctrl.seed);
    gv_kv("TEMPERATURE_MILLI", g_ctrl.temperature_milli);
    gv_kv("CTRL_SET", (u64)g_any_set);
    gv_flush();
}

const Gv3Ctrl *Gv3_CtrlState(void) {
    ensure();
    return &g_ctrl;
}
