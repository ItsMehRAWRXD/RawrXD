/* Benchmark-compatible question and final-answer interface.
   Adapter scratch is stack/heap local. Retained reconstruction uses the TLS intel bind. */
#include "gv3.h"
#include "gv3_sem.h"
#include "gv3_telem.h"
#include "gv3_intel.h"

static void adapt_puts(char *out, u32 cap, u32 *n, const char *s) {
    while (*s && *n + 1 < cap) out[(*n)++] = *s++;
    out[*n] = 0;
}
static int gram_keep(char c) {
    c = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '%' || c == '-' || c == '.';
}
static u32 count_gram_toks(const char *text) {
    u32 i = 0, n = 0;
    if (!text) return 0;
    while (text[i]) {
        while (text[i] && !gram_keep(text[i])) i++;
        if (!text[i]) break;
        while (text[i] && gram_keep(text[i])) i++;
        n++;
    }
    return n;
}

int gv3_eval_adapt(const char *raw, char *out, u32 cap) {
    char answer[SEM_ANS], trace[SEM_TRACE], num[24];
    u32 n = 0; i64 v = 0;
    if (!raw || !out || cap < 32) return SEM_INVALID;
    out[0] = 0;
    if (gv3_sem_solve(raw, answer, sizeof answer, trace, sizeof trace) != SEM_OK) {
        adapt_puts(out, cap, &n, "decision abstain\nreason the adapter could not independently solve the raw question\n");
        return SEM_UNKNOWN;
    }
    {
        u32 tcap = count_gram_toks(raw); SemTok *tok; u32 tn = 0, i, want_num = 0;
        if (!tcap) tcap = 1;
        tok = (SemTok *)gv_alloc((u64)tcap * sizeof(SemTok));
        if (tok && gv3_grammar_parse(raw, tok, tcap, &tn) == SEM_OK) {
            for (i = 0; i < tn; i++) if (sem_ieq(tok[i].text, "only") || sem_ieq(tok[i].text, "single") || sem_ieq(tok[i].text, "just")) want_num = 1;
        }
        gv_free(tok);
        if (want_num) {
            u32 k = 0;
            if (answer[0] == '-') k++;
            while (answer[k] >= '0' && answer[k] <= '9') k++;
            if (k && (answer[0] != '-' || k > 1)) answer[k] = 0;
        }
    }
    if (gv3_constraint_check(raw, answer) != SEM_OK) {
        adapt_puts(out, cap, &n, "decision abstain\nreason the generated answer violates an instruction constraint\n");
        return SEM_CONFLICT;
    }
    {
        i64 again = 0; char ignore[8];
        if (gv3_compose_question(raw, &again, ignore, sizeof ignore) == SEM_OK) {
            u32 k = 0; i64 got = 0; int neg = 0;
            if (answer[0] == '-') { neg = 1; k++; }
            while (answer[k] >= '0' && answer[k] <= '9') { got = got * 10 + (answer[k] - '0'); k++; }
            if (neg) got = -got;
            if (k && got != again) {
                adapt_puts(out, cap, &n, "decision abstain\nreason independent recomputation disagreed with the generated answer\n");
                return SEM_CONFLICT;
            }
        }
    }
    {
        int sem = gv3_semantic_result_check(raw, answer);
        if (sem != SEM_OK) {
            if (!(sem == SEM_UNKNOWN && gv3_anagenesis_verify(raw, answer))) {
                gv3_telem_verify(1, 1, 1, 1, 0, 0, 1, "semantic-check", 1);
                adapt_puts(out, cap, &n, "decision abstain\nreason semantic verification rejected the generated answer\n");
                return SEM_CONFLICT;
            }
        }
    }
    gv3_telem_verify(1, 1, 1, 1, 1, 1, 1, "semantic-check", 0);
    gv3_telem_answer(1, 1, 1, 0);
    adapt_puts(out, cap, &n, trace);
    adapt_puts(out, cap, &n, "final_answer ");
    adapt_puts(out, cap, &n, answer);
    adapt_puts(out, cap, &n, "\nverified 1\nconfidence high\ndecision accept\n");
    (void)v; (void)num;
    return SEM_OK;
}

int gv3_sem_solve(const char *text, char *answer, u32 acap, char *trace, u32 tcap) {
    i64 value = 0, objects = 0; SemGraph *ast; SemTok *tok; char unit[SEM_WORD];
    const char *p; u32 n = 0, i;
    if (!text || !answer || !acap) return SEM_INVALID;
    answer[0] = 0; unit[0] = 0;
    if (trace && tcap) trace[0] = 0;
    if (text) {
        const char *t = text;
        while (*t) {
            if ((t[0] == 't' || t[0] == 'T') && (t[1] == 'h' || t[1] == 'H') &&
                (t[2] == 'e' || t[2] == 'E') && (t[3] == 'n' || t[3] == 'N') &&
                (t == text || t[-1] == ' ') && (t[4] == 0 || t[4] == ' ' || t[4] == ','))
                return SEM_UNKNOWN;
            t++;
        }
    }
    if (gv3_compose_question(text, &value, trace, tcap) == SEM_OK) {
        u32 tcap = count_gram_toks(text);
        if (!tcap) tcap = 1;
        tok = (SemTok *)gv_alloc((u64)tcap * sizeof(SemTok));
        if (tok) {
            gv3_grammar_parse(text, tok, tcap, &n);
            for (i = 0; i < n; i++) if (sem_ieq(tok[i].text, "components") || sem_ieq(tok[i].text, "component"))
                sem_copy(unit, sizeof unit, "components");
            gv_free(tok);
        }
        return gv3_generate_answer(value, unit, answer, acap);
    }
    p = text;
    while (*p && (*p < '0' || *p > '9')) p++;
    if (*p && (sem_starts(text, "grid") || sem_starts(text, "count objects") || sem_starts(text, "how many objects"))) {
        if (gv3_vision_count(text, &objects) == SEM_OK) return gv3_generate_answer(objects, "objects", answer, acap);
    }
    ast = (SemGraph *)gv_alloc(sizeof(SemGraph));
    if (ast && gv3_ast_parse(text, ast) == SEM_OK && gv3_program_eval(ast, 0, &value) == SEM_OK) {
        gv_free(ast); return gv3_generate_answer(value, 0, answer, acap);
    }
    gv_free(ast);
    if (gv3_knowledge_ask(text, answer, acap) == SEM_OK) return SEM_OK;
    return SEM_UNKNOWN;
}

int Gv3_SemAskW(const wchar_t *query) {
    char *q, ans[SEM_ANS], tr[SEM_TRACE];
    i64 expect = 0, got = 0;
    u32 k = 0;
    int neg = 0;
    if (!query) return 0;
    q = gv_utf8(query);
    if (!q) return 0;
    if (gv3_sem_solve(q, ans, sizeof ans, tr, sizeof tr) != SEM_OK || !ans[0]) {
        gv_free(q);
        return 0;
    }
    if (gv3_compose_question(q, &expect, tr, sizeof tr) == SEM_OK) {
        if (ans[0] == '-') { neg = 1; k++; }
        while (ans[k] >= '0' && ans[k] <= '9') {
            got = got * 10 + (ans[k] - '0');
            k++;
        }
        if (neg) got = -got;
        if (!k || got != expect) {
            gv_free(q);
            return 0;
        }
    }
    if (gv3_semantic_result_check(q, ans) == SEM_CONFLICT) {
        gv_free(q);
        return 0;
    }
    gv_puts(ans);
    gv_puts("\r\n");
    gv_flush();
    gv_free(q);
    return 1;
}
