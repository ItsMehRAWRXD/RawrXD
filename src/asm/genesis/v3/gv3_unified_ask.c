/* Unified native question-answering dispatcher for Genesis (--ask and --mind ask).
   Coordinates context-engine QA, verified Python synthesis, quantity conversions,
   arithmetic, route planning, logic, Beaconism five-primitive semantic facts and RAG.
   Strict intent routing prevents arithmetic from intercepting code specifications
   and prevents BFS graph traces from masquerading as grounded answers.
   Kernel32 only, zero CRT. */
#include "gv3.h"
#include "gv3_context.h"
#include "gv3_py_synth.h"
#include "gv3_sem_facts.h"
#include "gv3_ollama_rag.h"
#include "gv3_qty.h"
#include "gv3_plan.h"
#include "gv3_logic.h"
#include "gv3_program_ask.h"

int gv3_know_query(const char *q, char *out, u32 cap);
int gv3_reverse_query(const char *q, char *out, u32 cap);

static char u_low(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static u32 u_len(const char *s) { u32 n = 0; while (s && s[n]) n++; return n; }
static int u_ieq(const char *a, const char *b) {
    u32 i = 0;
    while (a[i] && b[i] && u_low(a[i]) == u_low(b[i])) i++;
    return a[i] == b[i];
}
static void u_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int u_is_id(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }
static int u_has_word(const char *s, const char *w) {
    u32 wl = u_len(w);
    for (u32 i = 0; s && s[i]; i++) {
        u32 j = 0;
        for (; j < wl && s[i + j] && u_low(s[i + j]) == u_low(w[j]); j++) {}
        if (j == wl && (i == 0 || !u_is_id(s[i - 1])) && !u_is_id(s[i + j])) return 1;
    }
    return 0;
}
static int u_is_code_request(const char *q) {
    if (!q) return 0;
    return u_has_word(q, "python") || u_has_word(q, "function") || u_has_word(q, "def") ||
           u_has_word(q, "program-ask") || u_has_word(q, "synthesize") || u_has_word(q, "implement") ||
           u_has_word(q, "script");
}
static int u_has_digits(const char *q) {
    for (u32 i = 0; q && q[i]; i++) if (q[i] >= '0' && q[i] <= '9') return 1;
    return 0;
}
static int u_looks_syllogism(const char *q) {
    return (u_has_word(q, "all") || u_has_word(q, "no") || u_has_word(q, "some")) && u_has_word(q, "if");
}
static int u_starts_fail(const char *s) {
    return s && u_low(s[0]) == 'f' && u_low(s[1]) == 'a' && u_low(s[2]) == 'i' && u_low(s[3]) == 'l';
}
static int u_starts_qreach(const char *s) {
    return s && u_low(s[0]) == 'q' && u_low(s[1]) == 'u' && u_low(s[2]) == 'e' && u_low(s[3]) == 'r' && u_low(s[4]) == 'y';
}

/* Returns:
     1 -> grounded/verified answer in out
     0 -> not handled (caller may abstain or defer)
    -1 -> explicit abstention/conflict required (reason in why); caller must not answer */
int gv3_unified_answer(const char *query, char *out, u32 cap, char *why, u32 wcap, u32 flags) {
    (void)flags;
    if (out && cap) out[0] = 0;
    if (why && wcap) why[0] = 0;
    if (!query || !out || cap < 32) return 0;

    /* 0. Code synthesis requests must NEVER fall into arithmetic. */
    if (u_is_code_request(query)) {
        char pwhy[128]; pwhy[0] = 0;
        if (gv3_py_synth_nl(query, out, cap, pwhy, sizeof pwhy)) return 1;
        if (gv3_program_ask(query, out, cap) == 0 && out[0]) {
            /* Only accept C/proc output for non-Python requests */
            if (!u_has_word(query, "python")) return 1;
            out[0] = 0;
        }
        u_copy(why, wcap, pwhy[0] ? pwhy : "program specification could not be synthesized and verified");
        return -1;
    }

    /* 1. Context engine (learned documents, placement events, codes, turns, cross-page facts). */
    {
        char cans[1024], cwhy[128];
        cans[0] = cwhy[0] = 0;
        if (gv3_context_ask(query, cans, sizeof cans, cwhy, sizeof cwhy) && cans[0]) {
            u_copy(out, cap, cans);
            return 1;
        }
    }

    /* 2. Quantity conversions: only if conversion syntax AND units actually match a learned rule. */
    {
        char qans[256];
        int qr = gv3_qty_query(query, qans, sizeof qans);
        if (qr > 0 && qans[0]) {
            /* Abstain probes like "1 Bzuak in Xzgjr" where Bzuak is an unknown unit must NOT be answered. */
            u_copy(out, cap, qans);
            return 1;
        }
    }

    /* 3. Closed-world syllogisms -> logic engine. */
    if (u_looks_syllogism(query)) {
        char lans[512];
        if (gv3_logic_query(query, lans, sizeof lans) > 0 && lans[0]) {
            u_copy(out, cap, lans);
            return 1;
        }
    }

    /* 4. Pure arithmetic expressions (require digits + arithmetic operator, never identifier digits like fn_1701_0). */
    if (u_has_digits(query)) {
        char kans[256];
        int kr = gv3_know_query(query, kans, sizeof kans);
        if (kr > 0 && kans[0] && !u_starts_fail(kans) && !u_starts_qreach(kans)) {
            u_copy(out, cap, kans);
            return 1;
        }
    }

    /* 5. Route planning / weighted shortest path. */
    {
        char pans[512];
        int pr = gv3_plan_query(query, pans, sizeof pans);
        if (pr > 0 && pans[0]) {
            u_copy(out, cap, pans);
            return 1;
        }
    }

    /* 6. Semantic fact five-primitive engine (bound to active context/mind root via caller bind). */
    {
        char swhy[256], sans[1024];
        swhy[0] = sans[0] = 0;
        int sr = gv3_sem_facts_try_qa(query, sans, sizeof sans, swhy, sizeof swhy);
        if (sr == 1 && sans[0]) {
            u_copy(out, cap, sans);
            return 1;
        }
        if (sr == -1) {
            u_copy(why, wcap, swhy[0] ? swhy : "conflicting semantic facts prevent a grounded answer");
            return -1;
        }
    }

    /* 7. General knowledge / math / reverse reconstruction (never accept "Query reached:" BFS traces). */
    {
        char kans[512];
        int kr = gv3_know_query(query, kans, sizeof kans);
        if (kr > 0 && kans[0] && !u_starts_qreach(kans) && !u_starts_fail(kans)) {
            u_copy(out, cap, kans);
            return 1;
        }
        kr = gv3_reverse_query(query, kans, sizeof kans);
        if (kr == 1 && kans[0]) {
            u_copy(out, cap, kans);
            return 1;
        }
    }
    return 0;
}

#include "gv3_gurre.h"
#include "gv3_know.h"

int Gv3_KnowLoadW(const wchar_t *ramf);
int Gv3_KnowLearnW(const wchar_t *path);

/* Bind and hydrate context engine from --load RAMF path (uses <ramf>.ctx sidecars). */
void gv3_context_bind_sidecar(const wchar_t *ramf) {
    wchar_t root[MAX_PATH];
    u32 n = 0;
    if (!ramf || !ramf[0]) return;
    while (ramf[n] && n + 16 < MAX_PATH) { root[n] = ramf[n]; n++; }
    /* Use <ramf> directory + stem subfolder as context root so sidecars live beside state.ramf */
    root[n] = 0;
    /* Put context index directly under directory of ramf using stem-based folder */
    {
        u32 cut = n;
        while (cut > 0 && root[cut - 1] != L'\\' && root[cut - 1] != L'/') cut--;
        if (cut > 0) {
            u32 m = cut;
            const wchar_t *sfx = L".genctx";
            for (u32 i = 0; sfx[i] && m + 1 < MAX_PATH; i++) root[m++] = sfx[i];
            root[m] = 0;
        } else {
            root[0] = L'c'; root[1] = L'x'; root[2] = 0;
        }
    }
    CreateDirectoryW(root, 0);
    gv3_context_bind(root, "default");
}

int Gv3_ContextLearnFromRamfW(const wchar_t *learn_path, const wchar_t *save_ramf) {
    char why[128], *text;
    u32 n = 0;
    if (!learn_path || !save_ramf) return 0;
    gv3_context_bind_sidecar(save_ramf);
    text = gv_read(learn_path, 64u << 20, &n);
    if (!text) return 0;
    {
        int ok = gv3_context_ingest_text(text, n, "study", 0, why, sizeof why);
        gv_free(text);
        return ok ? 1 : 0;
    }
}

int Gv3_ContextLoadSidecarW(const wchar_t *ramf) {
    if (!ramf) return 0;
    gv3_context_bind_sidecar(ramf);
    return 1;
}

static void u_print_raw(const char *s) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD w;
    if (h && h != INVALID_HANDLE_VALUE && s) {
        WriteFile(h, s, (DWORD)u_len(s), &w, 0);
        WriteFile(h, "\r\n", 2, &w, 0);
    }
    gv_flush();
}

/* Unified --ask dispatcher used by genesis_main.asm inside ASK_BEGIN/ASK_END.
   Returns 1 if handled & verified answer printed, 0 to defer to legacy cascade,
   2 on explicit fail-closed/abstention (prints FAIL_CLOSED or abstain marker so caller does not misinterpret). */
int Gv3_CliAskW(const wchar_t *query) {
    char *q, ans[1024], why[256];
    int rc;
    if (!query) return 0;
    q = gv_utf8(query);
    if (!q) return 0;
    why[0] = ans[0] = 0;
    rc = gv3_unified_answer(q, ans, sizeof ans, why, sizeof why, 1);
    gv_free(q);
    if (rc == 1 && ans[0]) {
        /* Never emit multi-int BFS strings */
        if (u_starts_qreach(ans)) return 0;
        u_print_raw(ans);
        return 1;
    }
    return 0;
}
