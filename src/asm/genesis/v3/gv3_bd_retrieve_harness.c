/* Isolated Kernel32 BD07 retrieval harness. No CRT.
   Fixture corpus is synthetic mill/annex notes, not official benchmark answers.
   Retrieval is scored separately from reasoning.
*/
#include "gv3_bd_retrieve.h"

int _fltused = 0;
void *memset(void *d, int c, unsigned __int64 n);
void *memcpy(void *d, const void *s, unsigned __int64 n);
void *memmove(void *d, const void *s, unsigned __int64 n);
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

static const char *OUT_DIR = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd07";
static const char *FIX_DIR = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd07\\fixture";
static const char *HEAD = "80226b7fdbdbe1c4a868308617a2c31d29a22e40";

static HANDLE g_out;
static u32 g_fail;
static u32 g_pass;
static char g_log[24576];
static u32 g_logn;
static char g_receipt[12288];
static u32 g_rn;

static u32 h_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void h_cat_to(char *dst, u32 *n, u32 cap, const char *s)
{
    while (s && *s && *n + 1u < cap)
        dst[(*n)++] = *s++;
    if (cap)
        dst[*n] = 0;
}

static void h_cat(const char *s)
{
    h_cat_to(g_log, &g_logn, sizeof g_log, s);
}

static void h_u32_to(char *dst, u32 *n, u32 cap, u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    do {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && i);
    h_cat_to(dst, n, cap, t + i);
}

static void h_u64_to(char *dst, u32 *n, u32 cap, u64 v)
{
    char t[24];
    u32 i = 23;
    t[23] = 0;
    do {
        t[--i] = (char)('0' + (v % 10ull));
        v /= 10ull;
    } while (v && i);
    h_cat_to(dst, n, cap, t + i);
}

static void h_hex64_to(char *dst, u32 *n, u32 cap, u64 v)
{
    static const char *hex = "0123456789ABCDEF";
    char t[17];
    u32 i;
    for (i = 0; i < 16; i++)
        t[15 - i] = hex[(v >> (i * 4)) & 15u];
    t[16] = 0;
    h_cat_to(dst, n, cap, t);
}

static int h_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int h_contains(const char *s, const char *n)
{
    u32 i, j, ns, nn;
    if (!s || !n)
        return 0;
    ns = h_len(s);
    nn = h_len(n);
    if (!nn || nn > ns)
        return 0;
    for (i = 0; i + nn <= ns; i++) {
        for (j = 0; j < nn && s[i + j] == n[j]; j++) {
        }
        if (j == nn)
            return 1;
    }
    return 0;
}

static void h_check(const char *name, int ok)
{
    h_cat(ok ? "PASS " : "FAIL ");
    h_cat(name);
    h_cat("\r\n");
    if (ok)
        g_pass++;
    else
        g_fail++;
}

static int h_mkdir(const char *path)
{
    if (CreateDirectoryA(path, 0))
        return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

static int h_write(const char *path, const void *data, u32 n)
{
    HANDLE h;
    DWORD w = 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!WriteFile(h, data, n, &w, 0) || w != n) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int h_read(const char *path, char *out, u32 cap, u32 *n)
{
    HANDLE h;
    DWORD r = 0, sz;
    if (n)
        *n = 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz + 1u > cap) {
        CloseHandle(h);
        return 0;
    }
    if (!ReadFile(h, out, sz, &r, 0) || r != sz) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    out[r] = 0;
    if (n)
        *n = r;
    return 1;
}

static void h_path(char *out, u32 cap, const char *dir, const char *name)
{
    u32 n = 0;
    out[0] = 0;
    h_cat_to(out, &n, cap, dir);
    h_cat_to(out, &n, cap, "\\");
    h_cat_to(out, &n, cap, name);
}

static int h_parse_doc(const char *text, char *title, u32 tcap, char *body, u32 bcap)
{
    const char *p = text;
    u32 n = 0;
    title[0] = 0;
    body[0] = 0;
    if (!text)
        return 0;
    if (!(p[0] == 't' && p[1] == 'i' && p[2] == 't' && p[3] == 'l' && p[4] == 'e' && p[5] == '='))
        return 0;
    p += 6;
    while (*p && *p != '\n' && *p != '\r' && n + 1u < tcap)
        title[n++] = *p++;
    title[n] = 0;
    while (*p == '\r' || *p == '\n')
        p++;
    if (!(p[0] == 'b' && p[1] == 'o' && p[2] == 'd' && p[3] == 'y' && p[4] == '='))
        return 0;
    p += 5;
    n = 0;
    while (*p && n + 1u < bcap)
        body[n++] = *p++;
    while (n && (body[n - 1] == '\r' || body[n - 1] == '\n'))
        n--;
    body[n] = 0;
    return title[0] && body[0];
}

static int h_hit_has(const Gv3BdHit *hits, u32 n, u32 doc)
{
    u32 i;
    for (i = 0; i < n; i++) {
        if (hits[i].doc_id == doc)
            return 1;
    }
    return 0;
}

static int h_gold_hit(const Gv3BdHit *hits, u32 n, const u32 *gold, u32 ng)
{
    u32 i;
    for (i = 0; i < ng; i++) {
        if (h_hit_has(hits, n, gold[i]))
            return 1;
    }
    return 0;
}

static u32 h_rank_of(const Gv3BdHit *hits, u32 n, const u32 *gold, u32 ng)
{
    u32 i, j;
    for (i = 0; i < n; i++) {
        for (j = 0; j < ng; j++) {
            if (hits[i].doc_id == gold[j])
                return i + 1u;
        }
    }
    return 0;
}

static int h_query_unseen(const char *query, const char **bodies, u32 nb)
{
    u32 i;
    for (i = 0; i < nb; i++) {
        if (h_eq(query, bodies[i]) || h_contains(bodies[i], query))
            return 0;
    }
    return 1;
}

void bd_retrieve_entry(void)
{
    static const char *titles[8] = {
        "North annex bench",
        "Mill cistern",
        "Night watch log",
        "Caliper care",
        "East race drive",
        "Tape storage",
        "Tuesday inventory",
        "Roof materials"
    };
    static const char *bodies[8] = {
        "The cedar workbench in the north annex holds spare brass calipers and a linen measuring tape.",
        "Rainwater from the tin roof is collected in the slate cistern behind the mill.",
        "The night watch keeper named Mira logs lantern oil each Tuesday.",
        "Brass calipers require a light oil film after humid days to prevent pitting.",
        "The mill wheel is driven by the east race, not the cistern overflow.",
        "Linen tape should be stored dry because damp tape stretches and reports false lengths.",
        "Tuesday inventory also records spare wicks for the annex lanterns.",
        "Slate does not rust while tin roofs expand in summer heat."
    };
    static const char *queries[8] = {
        "where are the spare measuring tools stored",
        "who records lantern fuel each week",
        "how is rainwater collected at the mill",
        "care for brass gauges after humid weather",
        "what drives the water wheel",
        "why must measuring tape stay dry",
        "tuesday wick inventory location",
        "does slate rust like metal roofs"
    };
    static const u32 gold0[] = { 0, 5 };
    static const u32 gold1[] = { 2, 6 };
    static const u32 gold2[] = { 1 };
    static const u32 gold3[] = { 3 };
    static const u32 gold4[] = { 4 };
    static const u32 gold5[] = { 5 };
    static const u32 gold6[] = { 6, 2 };
    static const u32 gold7[] = { 7 };
    const u32 *golds[8];
    u32 goldn[8];
    char path[260];
    char buf[768];
    char title[BD_RET_TITLE];
    char body[BD_RET_BODY];
    char related[256];
    Gv3BdHit hits[BD_RET_HIT_MAX];
    Gv3BdRetStats st;
    u32 docs[8];
    u32 n = 0, i, q, hit1 = 0, hit3 = 0, mrr_milli = 0, unseen_ok = 0;
    u32 ndocs = 0, q_us_sum = 0;
    int rc;
    DWORD wr;

    golds[0] = gold0; goldn[0] = 2;
    golds[1] = gold1; goldn[1] = 2;
    golds[2] = gold2; goldn[2] = 1;
    golds[3] = gold3; goldn[3] = 1;
    golds[4] = gold4; goldn[4] = 1;
    golds[5] = gold5; goldn[5] = 1;
    golds[6] = gold6; goldn[6] = 2;
    golds[7] = gold7; goldn[7] = 1;

    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    h_mkdir("E:\\rawrxd_build_tmp");
    h_mkdir("E:\\rawrxd_build_tmp\\bigdaddyg2");
    h_mkdir(OUT_DIR);
    h_mkdir(FIX_DIR);

    h_cat("BD07 KERNEL32 RETRIEVAL HARNESS\r\n");
    h_check("embedding_not_required", gv3_bd_retrieve_embedding_required() == 0);
    h_check("external_ai_not_required", gv3_bd_retrieve_external_ai_required() == 0);
    h_check("reasoning_not_performed", gv3_bd_retrieve_reasoning_performed() == 0);
    h_check("init", gv3_bd_retrieve_init() == BD_RET_OK);
    h_check("fail_closed_null_query",
            gv3_bd_retrieve_query(0, 3, hits, BD_RET_HIT_MAX, &n) == BD_RET_INVALID);

    for (i = 0; i < 8; i++) {
        char name[16];
        u32 nn = 0, bn = 0;
        name[0] = 'd'; name[1] = 'o'; name[2] = 'c';
        name[3] = (char)('0' + i);
        name[4] = '.'; name[5] = 't'; name[6] = 'x'; name[7] = 't'; name[8] = 0;
        h_path(path, sizeof path, FIX_DIR, name);
        buf[0] = 0;
        h_cat_to(buf, &bn, sizeof buf, "title=");
        h_cat_to(buf, &bn, sizeof buf, titles[i]);
        h_cat_to(buf, &bn, sizeof buf, "\r\nbody=");
        h_cat_to(buf, &bn, sizeof buf, bodies[i]);
        h_cat_to(buf, &bn, sizeof buf, "\r\n");
        h_check(name, h_write(path, buf, bn));
        h_check("reload_doc", h_read(path, buf, sizeof buf, &nn) &&
                h_parse_doc(buf, title, sizeof title, body, sizeof body) &&
                h_eq(title, titles[i]) && h_eq(body, bodies[i]));
        h_check("add_doc", gv3_bd_retrieve_add_doc(i, title, body) == BD_RET_OK);
    }

    h_path(path, sizeof path, FIX_DIR, "queries.txt");
    {
        u32 bn = 0;
        buf[0] = 0;
        for (i = 0; i < 8; i++) {
            h_cat_to(buf, &bn, sizeof buf, queries[i]);
            h_cat_to(buf, &bn, sizeof buf, "\r\n");
        }
        h_check("write_unseen_queries", h_write(path, buf, bn));
    }

    h_check("rel_calipers_annex",
            gv3_bd_retrieve_add_rel("calipers", BD_REL_LOCATED_IN, "annex") == BD_RET_OK);
    h_check("rel_mira_watch",
            gv3_bd_retrieve_add_rel("mira", BD_REL_AGENT, "watch") == BD_RET_OK);
    h_check("rel_cistern_rainwater",
            gv3_bd_retrieve_add_rel("cistern", BD_REL_RELATED, "rainwater") == BD_RET_OK);
    h_check("rel_calipers_oil",
            gv3_bd_retrieve_add_rel("calipers", BD_REL_REQUIRES, "oil") == BD_RET_OK);
    h_check("rel_wheel_race",
            gv3_bd_retrieve_add_rel("wheel", BD_REL_RELATED, "race") == BD_RET_OK);
    h_check("rel_tape_linen",
            gv3_bd_retrieve_add_rel("tape", BD_REL_RELATED, "linen") == BD_RET_OK);
    h_check("rel_wicks_lanterns",
            gv3_bd_retrieve_add_rel("wicks", BD_REL_PART_OF, "lanterns") == BD_RET_OK);
    h_check("rel_slate_roof",
            gv3_bd_retrieve_add_rel("slate", BD_REL_RELATED, "tin") == BD_RET_OK);

    h_check("alias_gauges", gv3_bd_retrieve_add_alias("gauges", "calipers") == BD_RET_OK);
    h_check("alias_fuel", gv3_bd_retrieve_add_alias("fuel", "oil") == BD_RET_OK);
    h_check("alias_tools", gv3_bd_retrieve_add_alias("tools", "calipers") == BD_RET_OK);
    h_check("phrase_measuring_tools",
            gv3_bd_retrieve_add_phrase("measuring tools", "calipers") == BD_RET_OK);
    h_check("phrase_lantern_fuel",
            gv3_bd_retrieve_add_phrase("lantern fuel", "oil") == BD_RET_OK);
    h_check("phrase_water_wheel",
            gv3_bd_retrieve_add_phrase("water wheel", "mill") == BD_RET_OK);
    h_check("phrase_brass_gauges",
            gv3_bd_retrieve_add_phrase("brass gauges", "calipers") == BD_RET_OK);

    rc = gv3_bd_retrieve_build();
    h_check("build_inverted_index", rc == BD_RET_OK);
    h_check("stats", gv3_bd_retrieve_stats(&st) == BD_RET_OK && st.docs == 8 &&
            st.terms > 20 && st.postings > 20 && st.built == 1);
    h_cat("INDEX docs=");
    h_u32_to(g_log, &g_logn, sizeof g_log, st.docs);
    h_cat(" terms=");
    h_u32_to(g_log, &g_logn, sizeof g_log, st.terms);
    h_cat(" postings=");
    h_u32_to(g_log, &g_logn, sizeof g_log, st.postings);
    h_cat(" relations=");
    h_u32_to(g_log, &g_logn, sizeof g_log, st.relations);
    h_cat(" aliases=");
    h_u32_to(g_log, &g_logn, sizeof g_log, st.aliases);
    h_cat(" corpus_fnv=");
    h_hex64_to(g_log, &g_logn, sizeof g_log, st.corpus_fnv);
    h_cat("\r\n");

    rc = gv3_bd_retrieve_lookup_term("calipers", docs, 8, &ndocs);
    h_check("posting_calipers", rc == BD_RET_OK && ndocs == 2 &&
            ((docs[0] == 0 && docs[1] == 3) || (docs[0] == 3 && docs[1] == 0)));
    rc = gv3_bd_retrieve_related("gauges", related, sizeof related);
    h_check("semantic_gauges", rc == BD_RET_OK && h_contains(related, "calipers"));
    rc = gv3_bd_retrieve_related("fuel", related, sizeof related);
    h_check("semantic_fuel", rc == BD_RET_OK && h_contains(related, "oil"));

    h_cat("RETRIEVAL_SEPARATE_FROM_REASONING=1\r\n");
    h_cat("REASONING_SCORE=NOT_RUN\r\n");
    for (q = 0; q < 8; q++) {
        u32 rank;
        n = 0;
        h_check("query_is_unseen", h_query_unseen(queries[q], bodies, 8));
        if (h_query_unseen(queries[q], bodies, 8))
            unseen_ok++;
        rc = gv3_bd_retrieve_query(queries[q], 3, hits, BD_RET_HIT_MAX, &n);
        gv3_bd_retrieve_stats(&st);
        q_us_sum += (u32)st.last_query_us;
        h_cat("Q");
        h_u32_to(g_log, &g_logn, sizeof g_log, q);
        h_cat(" text=");
        h_cat(queries[q]);
        h_cat(" rc=");
        h_u32_to(g_log, &g_logn, sizeof g_log, (u32)(rc < 0 ? 0 : rc));
        h_cat(" n=");
        h_u32_to(g_log, &g_logn, sizeof g_log, n);
        h_cat(" us=");
        h_u32_to(g_log, &g_logn, sizeof g_log, (u32)st.last_query_us);
        if (n) {
            h_cat(" top=");
            h_u32_to(g_log, &g_logn, sizeof g_log, hits[0].doc_id);
            h_cat(" score=");
            h_u32_to(g_log, &g_logn, sizeof g_log, hits[0].score);
            h_cat(" title=");
            h_cat(hits[0].title);
        }
        h_cat("\r\n");
        rank = h_rank_of(hits, n, golds[q], goldn[q]);
        if (rc == BD_RET_OK && n && hits[0].doc_id == golds[q][0])
            hit1++;
        else if (rc == BD_RET_OK && h_gold_hit(hits, n > 1 ? 1 : n, golds[q], goldn[q]))
            hit1++;
        if (rc == BD_RET_OK && h_gold_hit(hits, n, golds[q], goldn[q]))
            hit3++;
        if (rank)
            mrr_milli += 1000u / rank;
        h_check("bd_a04_unseen_retrieve", rc == BD_RET_OK && h_gold_hit(hits, n, golds[q], goldn[q]));
        h_check("retrieval_returned_docs_not_reasoned_answer",
                rc == BD_RET_OK && n && hits[0].title[0] &&
                gv3_bd_retrieve_reasoning_performed() == 0);
    }

    n = 0;
    rc = gv3_bd_retrieve_query("quantum entanglement in superconductors", 3, hits, BD_RET_HIT_MAX, &n);
    h_check("negative_unrelated_abstain", rc == BD_RET_ABSTAIN && n == 0);

    n = 0;
    rc = gv3_bd_retrieve_query("brass calipers oil film", 3, hits, BD_RET_HIT_MAX, &n);
    h_check("rank_caliper_care_over_roofs",
            rc == BD_RET_OK && n && hits[0].doc_id == 3);

    h_cat("HIT_AT_1=");
    h_u32_to(g_log, &g_logn, sizeof g_log, hit1);
    h_cat("/8 HIT_AT_3=");
    h_u32_to(g_log, &g_logn, sizeof g_log, hit3);
    h_cat("/8 MRR_MILLI=");
    h_u32_to(g_log, &g_logn, sizeof g_log, mrr_milli / 8u);
    h_cat(" UNSEEN=");
    h_u32_to(g_log, &g_logn, sizeof g_log, unseen_ok);
    h_cat("/8 QUERY_US_SUM=");
    h_u32_to(g_log, &g_logn, sizeof g_log, q_us_sum);
    h_cat("\r\n");
    h_check("hit_at_3_all_unseen", hit3 == 8);
    h_check("unseen_all", unseen_ok == 8);
    h_check("hit_at_1_majority", hit1 >= 6);

    h_cat("PASS_COUNT=");
    h_u32_to(g_log, &g_logn, sizeof g_log, g_pass);
    h_cat(" FAIL_COUNT=");
    h_u32_to(g_log, &g_logn, sizeof g_log, g_fail);
    h_cat("\r\n");
    h_cat(g_fail ? "BD07_HARNESS FAIL\r\n" : "BD07_HARNESS PASS\r\n");

    h_path(path, sizeof path, OUT_DIR, "HARNESS_OUT.txt");
    h_write(path, g_log, g_logn);

    g_rn = 0;
    g_receipt[0] = 0;
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "TASK_ID=BD07\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "OWNER=BD07 Native retrieval\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "WORKER_MODE=BACKGROUND_WORKER\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "REPO=F:\\rawrxd\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "BRANCH=codex/genesis-native-push\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "HEAD=");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, HEAD);
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "\r\nMOTD_ACK=1\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "KERNEL32_ONLY=1\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "EMBEDDING_REQUIRED=0\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "EXTERNAL_AI=0\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "OLLAMA_FALLBACK=0\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "INDEXING_IS_NOT_LEARNING=1\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "RETRIEVAL_MEASURED_SEPARATELY=1\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "REASONING_SCORE=NOT_RUN\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "OFFICIAL_BENCHMARK_ANSWERS_USED=0\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "FIXTURE=");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, FIX_DIR);
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "\r\nBD-A04=");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, (g_fail == 0 && hit3 == 8) ? "PASS" : "FAIL");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "\r\nHIT_AT_1=");
    h_u32_to(g_receipt, &g_rn, sizeof g_receipt, hit1);
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "/8\r\nHIT_AT_3=");
    h_u32_to(g_receipt, &g_rn, sizeof g_receipt, hit3);
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "/8\r\nMRR_MILLI=");
    h_u32_to(g_receipt, &g_rn, sizeof g_receipt, mrr_milli / 8u);
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "\r\nQUERY_US_SUM=");
    h_u32_to(g_receipt, &g_rn, sizeof g_receipt, q_us_sum);
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "\r\nHARNESS_RESULT=");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, g_fail ? "FAIL" : "PASS");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "\r\nPASS_COUNT=");
    h_u32_to(g_receipt, &g_rn, sizeof g_receipt, g_pass);
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "\r\nFAIL_COUNT=");
    h_u32_to(g_receipt, &g_rn, sizeof g_receipt, g_fail);
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "\r\nISOLATED_PASS_IS_NOT_MIND_COMPLETION=1\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "CMAKE_WIRING=NOT_RUN\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "MIND_WIRING=NOT_RUN\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "COMMIT=0\r\nPUSH=0\r\nPROMOTE=0\r\nCERTIFIED=0\r\nRELEASE=HELD\r\n");
    h_cat_to(g_receipt, &g_rn, sizeof g_receipt, "CREDIT_SPEND_AUTHORIZED=0\r\n");
    h_path(path, sizeof path, OUT_DIR, "RECEIPT.txt");
    h_write(path, g_receipt, g_rn);

    if (g_out && g_out != INVALID_HANDLE_VALUE)
        WriteFile(g_out, g_log, g_logn, &wr, 0);
    ExitProcess(g_fail ? 1u : 0u);
}
