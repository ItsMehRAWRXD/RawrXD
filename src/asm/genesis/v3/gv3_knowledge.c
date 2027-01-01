/* Semantic knowledge acquisition and overlap retrieval. Ties abstain. */
#include "gv3_sem.h"

#define KNOW_MAX 128
#define KNOW_LINE 240

static char *g_know;
static u32 g_nknow;

int gv3_map_retain(const char *src, const char *dst, const i64 *a, const i64 *b, u32 n);

static int know_content(const char *w) {
    return !(sem_ieq(w, "the") || sem_ieq(w, "a") || sem_ieq(w, "an") || sem_ieq(w, "is") ||
             sem_ieq(w, "are") || sem_ieq(w, "of") || sem_ieq(w, "to") || sem_ieq(w, "and") ||
             sem_ieq(w, "what") || sem_ieq(w, "who") || sem_ieq(w, "how") || sem_ieq(w, "does") ||
             sem_ieq(w, "maps") || sem_ieq(w, "map") || sem_ieq(w, "transfer"));
}
static char *know_slot(u32 i) { return g_know + (u64)i * KNOW_LINE; }
static int know_ready(void) {
    if (g_know) return 1;
    g_know = (char *)gv_alloc((u64)KNOW_MAX * KNOW_LINE);
    return g_know != 0;
}

static void retain_from_tokens(const SemTok *tok, u32 n) {
    u32 i, nv = 0; i64 vals[16];
    for (i = 0; i + 2 < n; i++) {
        if ((sem_ieq(tok[i + 1].text, "maps") || sem_ieq(tok[i + 1].text, "map") ||
             sem_ieq(tok[i + 1].text, "transfers")) && tok[i].kind != SEM_VALUE && tok[i + 2].kind != SEM_VALUE)
            gv3_map_retain(tok[i].text, tok[i + 2].text, 0, 0, 0);
    }
    for (i = 0; i < n && nv < 16; i++) if (tok[i].kind == SEM_VALUE && tok[i].flags != 2 && tok[i].flags != 6)
        vals[nv++] = (tok[i].flags == 5) ? tok[i].num / SEM_SCALE : tok[i].num;
    for (i = 0; i < n; i++) {
        if ((sem_ieq(tok[i].text, "maps") || sem_ieq(tok[i].text, "map")) && nv >= 4 && (nv % 2) == 0)
            gv3_map_retain("sequence", "sequence", vals, vals + nv / 2, nv / 2);
    }
}

int gv3_knowledge_ingest(const char *text) {
    SemTok *tok; u32 n = 0, i, k = 0;
    if (!text || !text[0] || !know_ready()) return SEM_INVALID;
    if (g_nknow >= KNOW_MAX) return SEM_CAPACITY;
    tok = (SemTok *)gv_alloc((u64)SEM_TOK_MAX * sizeof(SemTok));
    if (!tok) return SEM_CAPACITY;
    if (gv3_grammar_parse(text, tok, SEM_TOK_MAX, &n) != SEM_OK) { gv_free(tok); return SEM_INVALID; }
    know_slot(g_nknow)[0] = 0;
    for (i = 0; i < n; i++) {
        u32 L = sem_len(know_slot(g_nknow));
        if (L && L + 1 < KNOW_LINE) know_slot(g_nknow)[L++] = ' ';
        for (k = 0; tok[i].text[k] && L + 1 < KNOW_LINE; k++) know_slot(g_nknow)[L++] = tok[i].text[k];
        know_slot(g_nknow)[L] = 0;
    }
    retain_from_tokens(tok, n);
    gv_free(tok);
    g_nknow++;
    return SEM_OK;
}

int gv3_knowledge_ask(const char *question, char *answer, u32 cap) {
    SemTok *q, *d; u32 qn = 0, i, j, best = 0, best_score = 0, ties = 0;
    if (!question || !answer || !cap) return SEM_INVALID;
    answer[0] = 0;
    if (!g_nknow) return SEM_UNKNOWN;
    q = (SemTok *)gv_alloc((u64)SEM_TOK_MAX * sizeof(SemTok));
    d = (SemTok *)gv_alloc((u64)SEM_TOK_MAX * sizeof(SemTok));
    if (!q || !d) { gv_free(q); gv_free(d); return SEM_CAPACITY; }
    if (gv3_grammar_parse(question, q, SEM_TOK_MAX, &qn) != SEM_OK) { gv_free(q); gv_free(d); return SEM_INVALID; }
    for (i = 0; i < g_nknow; i++) {
        u32 dn = 0, score = 0;
        gv3_grammar_parse(know_slot(i), d, SEM_TOK_MAX, &dn);
        for (j = 0; j < qn; j++) {
            u32 k;
            if (!know_content(q[j].text)) continue;
            for (k = 0; k < dn; k++) if (sem_ieq(q[j].text, d[k].text)) { score++; break; }
        }
        if (score > best_score) { best_score = score; best = i; ties = 1; }
        else if (score && score == best_score) ties++;
    }
    gv_free(q); gv_free(d);
    if (best_score < 2) return SEM_UNKNOWN;
    if (ties != 1) return SEM_UNKNOWN;
    sem_copy(answer, cap, know_slot(best));
    return SEM_OK;
}
