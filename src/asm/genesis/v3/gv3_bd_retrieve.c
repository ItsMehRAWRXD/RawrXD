/* Native inverted-index retrieval for BigDaddyG2. Kernel32 only, no CRT.
   Reuses FNV-1a sparse hashing constants from the genesis sparse indexer
   and leaves gv3_retrieve.c / gv3_sem_index.c unmodified.
*/
#include "gv3_bd_retrieve.h"

enum {
    BD_TERM_MAX = 1024,
    BD_POST_MAX = 4096,
    BD_BUCKET = 2048,
    BD_ALIAS_MAX = 64,
    BD_PHRASE_MAX = 32,
    BD_DOC_TERM_MAX = 96
};

typedef struct {
    u32 id;
    u32 tok_n;
    char title[BD_RET_TITLE];
    char body[BD_RET_BODY];
} BdDoc;

typedef struct {
    char term[BD_RET_TERM];
    u64 hash;
    u32 post_off;
    u32 post_n;
    u32 df;
} BdTerm;

typedef struct {
    u32 doc;
    u32 tf;
} BdPost;

typedef struct {
    char a[BD_RET_TERM];
    char b[BD_RET_TERM];
    u32 rel;
} BdRel;

typedef struct {
    char from[BD_RET_TERM];
    char to[BD_RET_TERM];
} BdAlias;

typedef struct {
    char p0[BD_RET_TERM];
    char p1[BD_RET_TERM];
    char to[BD_RET_TERM];
} BdPhrase;

typedef struct {
    char term[BD_RET_TERM];
    u32 tf;
} BdLocal;

static BdDoc g_doc[BD_RET_DOC_MAX];
static u32 g_ndoc;
static BdTerm g_term[BD_TERM_MAX];
static u32 g_nterm;
static BdPost g_post[BD_POST_MAX];
static u32 g_npost;
static int g_bucket[BD_BUCKET];
static BdRel g_rel[BD_RET_REL_MAX];
static u32 g_nrel;
static BdAlias g_alias[BD_ALIAS_MAX];
static u32 g_nalias;
static BdPhrase g_phrase[BD_PHRASE_MAX];
static u32 g_nphrase;
static u32 g_built;
static u32 g_inited;
static u64 g_last_us;
static u64 g_corpus_fnv;
static BdLocal g_loc[BD_DOC_TERM_MAX];
static u32 g_counts[BD_TERM_MAX];
static char g_qterm[BD_RET_QTERM_MAX][BD_RET_TERM];
static u32 g_expm[BD_RET_QTERM_MAX];
static u32 g_score[BD_RET_DOC_MAX];
static u32 g_matched[BD_RET_DOC_MAX];
static u32 g_usedexp[BD_RET_DOC_MAX];
static Gv3BdHit g_tmp[BD_RET_DOC_MAX];

static void bd_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 bd_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char bd_low(char c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return c;
}

static int bd_eq(const char *a, const char *b)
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

static int bd_tokch(char c)
{
    c = bd_low(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}

static void bd_ncpy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

u64 gv3_bd_retrieve_fnv1a64(const void *p, u64 n)
{
    const u8 *b = (const u8 *)p;
    u64 h = 0xCBF29CE484222325ull;
    if (!p && n)
        return 0;
    while (n--) {
        h ^= *b++;
        h *= 0x100000001B3ull;
    }
    return h;
}

static u64 bd_hash_term(const char *term)
{
    return gv3_bd_retrieve_fnv1a64(term, bd_len(term));
}

static int bd_stop(const char *t)
{
    static const char *stop[] = {
        "a", "an", "the", "of", "to", "in", "on", "for", "and", "or",
        "is", "are", "was", "were", "be", "been", "what", "who", "where",
        "how", "why", "from", "with", "after", "each", "at", "by", "as",
        "it", "its", "this", "that", "these", "those", "do", "does", "did",
        "must", "stay", "kept", "stored", "any", "into", "than", 0
    };
    u32 i;
    if (!t || !t[0])
        return 1;
    for (i = 0; stop[i]; i++) {
        if (bd_eq(t, stop[i]))
            return 1;
    }
    return 0;
}

static int bd_next_tok(const char **pp, char *out, u32 cap)
{
    const char *p;
    u32 n = 0;
    if (!pp || !*pp || !out || cap < 2)
        return 0;
    p = *pp;
    while (*p && !bd_tokch(*p))
        p++;
    if (!*p) {
        *pp = p;
        out[0] = 0;
        return 0;
    }
    while (*p && bd_tokch(*p) && n + 1u < cap) {
        out[n++] = bd_low(*p);
        p++;
    }
    while (*p && bd_tokch(*p))
        p++;
    out[n] = 0;
    *pp = p;
    return n != 0;
}

static int bd_find_term(const char *term)
{
    u64 h;
    u32 i, slot;
    if (!term || !term[0] || !g_nterm)
        return -1;
    h = bd_hash_term(term);
    slot = (u32)(h & (BD_BUCKET - 1u));
    for (i = 0; i < BD_BUCKET; i++) {
        int idx = g_bucket[(slot + i) & (BD_BUCKET - 1u)];
        if (idx < 0)
            return -1;
        if (g_term[idx].hash == h && bd_eq(g_term[idx].term, term))
            return idx;
    }
    return -1;
}

static int bd_intern(const char *term, u32 *idx)
{
    u64 h;
    u32 i, slot;
    int found;
    if (!term || !term[0] || !idx)
        return BD_RET_INVALID;
    found = bd_find_term(term);
    if (found >= 0) {
        *idx = (u32)found;
        return BD_RET_OK;
    }
    if (g_nterm >= BD_TERM_MAX)
        return BD_RET_CAPACITY;
    h = bd_hash_term(term);
    slot = (u32)(h & (BD_BUCKET - 1u));
    for (i = 0; i < BD_BUCKET; i++) {
        u32 b = (slot + i) & (BD_BUCKET - 1u);
        if (g_bucket[b] < 0) {
            bd_ncpy(g_term[g_nterm].term, BD_RET_TERM, term);
            g_term[g_nterm].hash = h;
            g_term[g_nterm].post_off = 0;
            g_term[g_nterm].post_n = 0;
            g_term[g_nterm].df = 0;
            g_bucket[b] = (int)g_nterm;
            *idx = g_nterm;
            g_nterm++;
            return BD_RET_OK;
        }
    }
    return BD_RET_CAPACITY;
}

static int bd_local_add(BdLocal *loc, u32 *n, const char *term)
{
    u32 i;
    for (i = 0; i < *n; i++) {
        if (bd_eq(loc[i].term, term)) {
            loc[i].tf++;
            return BD_RET_OK;
        }
    }
    if (*n >= BD_DOC_TERM_MAX)
        return BD_RET_CAPACITY;
    bd_ncpy(loc[*n].term, BD_RET_TERM, term);
    loc[*n].tf = 1;
    (*n)++;
    return BD_RET_OK;
}

static void bd_index_text(const char *text, BdLocal *loc, u32 *n)
{
    const char *p = text;
    char tok[BD_RET_TERM];
    while (bd_next_tok(&p, tok, BD_RET_TERM)) {
        if (bd_stop(tok))
            continue;
        if (bd_local_add(loc, n, tok) != BD_RET_OK)
            return;
    }
}

int gv3_bd_retrieve_init(void)
{
    u32 i;
    gv3_bd_retrieve_reset();
    for (i = 0; i < BD_BUCKET; i++)
        g_bucket[i] = -1;
    g_inited = 1;
    g_corpus_fnv = 0xCBF29CE484222325ull;
    return BD_RET_OK;
}

void gv3_bd_retrieve_reset(void)
{
    bd_zero(g_doc, sizeof g_doc);
    bd_zero(g_term, sizeof g_term);
    bd_zero(g_post, sizeof g_post);
    bd_zero(g_rel, sizeof g_rel);
    bd_zero(g_alias, sizeof g_alias);
    bd_zero(g_phrase, sizeof g_phrase);
    g_ndoc = 0;
    g_nterm = 0;
    g_npost = 0;
    g_nrel = 0;
    g_nalias = 0;
    g_nphrase = 0;
    g_built = 0;
    g_last_us = 0;
    g_corpus_fnv = 0;
}

int gv3_bd_retrieve_add_doc(u32 doc_id, const char *title, const char *body)
{
    u32 i;
    u64 h;
    if (!g_inited || !title || !body || !title[0] || !body[0])
        return BD_RET_INVALID;
    if (g_built)
        return BD_RET_INVALID;
    if (g_ndoc >= BD_RET_DOC_MAX)
        return BD_RET_CAPACITY;
    if (bd_len(title) >= BD_RET_TITLE || bd_len(body) >= BD_RET_BODY)
        return BD_RET_CAPACITY;
    for (i = 0; i < g_ndoc; i++) {
        if (g_doc[i].id == doc_id)
            return BD_RET_INVALID;
    }
    g_doc[g_ndoc].id = doc_id;
    g_doc[g_ndoc].tok_n = 0;
    bd_ncpy(g_doc[g_ndoc].title, BD_RET_TITLE, title);
    bd_ncpy(g_doc[g_ndoc].body, BD_RET_BODY, body);
    h = gv3_bd_retrieve_fnv1a64(title, bd_len(title));
    g_corpus_fnv ^= h;
    g_corpus_fnv *= 0x100000001B3ull;
    h = gv3_bd_retrieve_fnv1a64(body, bd_len(body));
    g_corpus_fnv ^= h;
    g_corpus_fnv *= 0x100000001B3ull;
    g_ndoc++;
    return BD_RET_OK;
}

int gv3_bd_retrieve_add_rel(const char *a, u32 rel, const char *b)
{
    if (!g_inited || !a || !b || !a[0] || !b[0] || rel == BD_REL_NONE)
        return BD_RET_INVALID;
    if (g_built)
        return BD_RET_INVALID;
    if (g_nrel >= BD_RET_REL_MAX)
        return BD_RET_CAPACITY;
    if (bd_len(a) >= BD_RET_TERM || bd_len(b) >= BD_RET_TERM)
        return BD_RET_CAPACITY;
    bd_ncpy(g_rel[g_nrel].a, BD_RET_TERM, a);
    bd_ncpy(g_rel[g_nrel].b, BD_RET_TERM, b);
    {
        u32 i;
        for (i = 0; g_rel[g_nrel].a[i]; i++)
            g_rel[g_nrel].a[i] = bd_low(g_rel[g_nrel].a[i]);
        for (i = 0; g_rel[g_nrel].b[i]; i++)
            g_rel[g_nrel].b[i] = bd_low(g_rel[g_nrel].b[i]);
    }
    g_rel[g_nrel].rel = rel;
    g_nrel++;
    return BD_RET_OK;
}

int gv3_bd_retrieve_add_alias(const char *from, const char *to)
{
    u32 i;
    if (!g_inited || !from || !to || !from[0] || !to[0])
        return BD_RET_INVALID;
    if (g_built)
        return BD_RET_INVALID;
    if (g_nalias >= BD_ALIAS_MAX)
        return BD_RET_CAPACITY;
    if (bd_len(from) >= BD_RET_TERM || bd_len(to) >= BD_RET_TERM)
        return BD_RET_CAPACITY;
    bd_ncpy(g_alias[g_nalias].from, BD_RET_TERM, from);
    bd_ncpy(g_alias[g_nalias].to, BD_RET_TERM, to);
    for (i = 0; g_alias[g_nalias].from[i]; i++)
        g_alias[g_nalias].from[i] = bd_low(g_alias[g_nalias].from[i]);
    for (i = 0; g_alias[g_nalias].to[i]; i++)
        g_alias[g_nalias].to[i] = bd_low(g_alias[g_nalias].to[i]);
    g_nalias++;
    return BD_RET_OK;
}

int gv3_bd_retrieve_add_phrase(const char *phrase, const char *expand_to)
{
    const char *p;
    char t0[BD_RET_TERM];
    char t1[BD_RET_TERM];
    u32 i;
    if (!g_inited || !phrase || !expand_to || !phrase[0] || !expand_to[0])
        return BD_RET_INVALID;
    if (g_built)
        return BD_RET_INVALID;
    if (g_nphrase >= BD_PHRASE_MAX)
        return BD_RET_CAPACITY;
    p = phrase;
    if (!bd_next_tok(&p, t0, BD_RET_TERM) || !bd_next_tok(&p, t1, BD_RET_TERM))
        return BD_RET_INVALID;
    bd_ncpy(g_phrase[g_nphrase].p0, BD_RET_TERM, t0);
    bd_ncpy(g_phrase[g_nphrase].p1, BD_RET_TERM, t1);
    bd_ncpy(g_phrase[g_nphrase].to, BD_RET_TERM, expand_to);
    for (i = 0; g_phrase[g_nphrase].to[i]; i++)
        g_phrase[g_nphrase].to[i] = bd_low(g_phrase[g_nphrase].to[i]);
    g_nphrase++;
    return BD_RET_OK;
}

int gv3_bd_retrieve_build(void)
{
    u32 d, i, t;
    u32 nloc;
    if (!g_inited || !g_ndoc)
        return BD_RET_INVALID;
    g_nterm = 0;
    g_npost = 0;
    for (i = 0; i < BD_BUCKET; i++)
        g_bucket[i] = -1;
    bd_zero(g_counts, sizeof g_counts);
    for (d = 0; d < g_ndoc; d++) {
        nloc = 0;
        bd_zero(g_loc, sizeof g_loc);
        bd_index_text(g_doc[d].title, g_loc, &nloc);
        bd_index_text(g_doc[d].body, g_loc, &nloc);
        g_doc[d].tok_n = 0;
        for (i = 0; i < nloc; i++)
            g_doc[d].tok_n += g_loc[i].tf;
        for (i = 0; i < nloc; i++) {
            if (bd_intern(g_loc[i].term, &t) != BD_RET_OK)
                return BD_RET_CAPACITY;
            g_counts[t]++;
        }
    }
    {
        u32 off = 0;
        for (t = 0; t < g_nterm; t++) {
            g_term[t].post_off = off;
            g_term[t].post_n = 0;
            g_term[t].df = g_counts[t];
            off += g_counts[t];
            if (off > BD_POST_MAX)
                return BD_RET_CAPACITY;
        }
        g_npost = off;
    }
    bd_zero(g_counts, sizeof g_counts);
    for (d = 0; d < g_ndoc; d++) {
        nloc = 0;
        bd_zero(g_loc, sizeof g_loc);
        bd_index_text(g_doc[d].title, g_loc, &nloc);
        bd_index_text(g_doc[d].body, g_loc, &nloc);
        for (i = 0; i < nloc; i++) {
            int idx = bd_find_term(g_loc[i].term);
            u32 slot;
            if (idx < 0)
                return BD_RET_INVALID;
            slot = g_term[idx].post_off + g_counts[idx];
            g_post[slot].doc = d;
            g_post[slot].tf = g_loc[i].tf;
            g_counts[idx]++;
            g_term[idx].post_n = g_counts[idx];
        }
    }
    g_built = 1;
    return BD_RET_OK;
}

static int bd_qterm_add(char qterm[][BD_RET_TERM], u32 *n, u32 *exp, u32 cap,
                        const char *term, u32 expanded)
{
    u32 i;
    if (!term || !term[0] || bd_stop(term))
        return BD_RET_OK;
    for (i = 0; i < *n; i++) {
        if (bd_eq(qterm[i], term)) {
            if (!expanded)
                exp[i] = 0;
            return BD_RET_OK;
        }
    }
    if (*n >= cap)
        return BD_RET_CAPACITY;
    bd_ncpy(qterm[*n], BD_RET_TERM, term);
    exp[*n] = expanded;
    (*n)++;
    return BD_RET_OK;
}

static void bd_expand_alias(const char *term, char qterm[][BD_RET_TERM], u32 *n,
                            u32 *exp, u32 cap)
{
    u32 i;
    for (i = 0; i < g_nalias; i++) {
        if (bd_eq(g_alias[i].from, term))
            bd_qterm_add(qterm, n, exp, cap, g_alias[i].to, 1);
        else if (bd_eq(g_alias[i].to, term))
            bd_qterm_add(qterm, n, exp, cap, g_alias[i].from, 1);
    }
}

static void bd_expand_rel(const char *term, char qterm[][BD_RET_TERM], u32 *n,
                          u32 *exp, u32 cap)
{
    u32 i;
    for (i = 0; i < g_nrel; i++) {
        if (g_rel[i].rel != BD_REL_ALIAS && g_rel[i].rel != BD_REL_RELATED)
            continue;
        if (bd_eq(g_rel[i].a, term))
            bd_qterm_add(qterm, n, exp, cap, g_rel[i].b, 1);
        else if (bd_eq(g_rel[i].b, term))
            bd_qterm_add(qterm, n, exp, cap, g_rel[i].a, 1);
    }
}

static u32 bd_idf(u32 df)
{
    u32 n = g_ndoc ? g_ndoc : 1;
    if (!df)
        return 0;
    return ((n - df + 1u) * 1000u) / (df + 1u);
}

static u32 bd_tfw(u32 tf)
{
    if (!tf)
        return 0;
    return (tf * 1000u) / (tf + 1u);
}

static int bd_title_has(u32 doc, const char *term)
{
    const char *p;
    char tok[BD_RET_TERM];
    p = g_doc[doc].title;
    while (bd_next_tok(&p, tok, BD_RET_TERM)) {
        if (bd_eq(tok, term))
            return 1;
    }
    return 0;
}

static void bd_sort_hits(Gv3BdHit *h, u32 n)
{
    u32 i, j;
    for (i = 1; i < n; i++) {
        Gv3BdHit key = h[i];
        j = i;
        while (j > 0 && (h[j - 1].score < key.score ||
                         (h[j - 1].score == key.score && h[j - 1].doc_id > key.doc_id))) {
            h[j] = h[j - 1];
            j--;
        }
        h[j] = key;
    }
}

static u64 bd_now_us(void)
{
    LARGE_INTEGER freq, ctr;
    if (!QueryPerformanceFrequency(&freq) || !freq.QuadPart)
        return 0;
    if (!QueryPerformanceCounter(&ctr))
        return 0;
    return (u64)((ctr.QuadPart * 1000000ull) / (u64)freq.QuadPart);
}

int gv3_bd_retrieve_query(const char *query, u32 k, Gv3BdHit *hits, u32 cap, u32 *n)
{
    u32 nq = 0;
    const char *p;
    char tok[BD_RET_TERM];
    char prev[BD_RET_TERM];
    u32 i, d, nh = 0;
    u64 t0, t1;
    if (n)
        *n = 0;
    if (!g_inited || !g_built || !query || !hits || !n || !cap || !k)
        return BD_RET_INVALID;
    if (k > cap)
        k = cap;
    if (k > BD_RET_HIT_MAX)
        k = BD_RET_HIT_MAX;
    t0 = bd_now_us();
    bd_zero(g_qterm, sizeof g_qterm);
    bd_zero(g_expm, sizeof g_expm);
    bd_zero(g_score, sizeof g_score);
    bd_zero(g_matched, sizeof g_matched);
    bd_zero(g_usedexp, sizeof g_usedexp);
    prev[0] = 0;
    p = query;
    while (bd_next_tok(&p, tok, BD_RET_TERM)) {
        if (prev[0]) {
            u32 pi;
            for (pi = 0; pi < g_nphrase; pi++) {
                if (bd_eq(g_phrase[pi].p0, prev) && bd_eq(g_phrase[pi].p1, tok))
                    bd_qterm_add(g_qterm, &nq, g_expm, BD_RET_QTERM_MAX, g_phrase[pi].to, 1);
            }
        }
        if (!bd_stop(tok)) {
            bd_qterm_add(g_qterm, &nq, g_expm, BD_RET_QTERM_MAX, tok, 0);
            bd_expand_alias(tok, g_qterm, &nq, g_expm, BD_RET_QTERM_MAX);
            bd_expand_rel(tok, g_qterm, &nq, g_expm, BD_RET_QTERM_MAX);
        }
        bd_ncpy(prev, BD_RET_TERM, tok);
    }
    if (!nq) {
        t1 = bd_now_us();
        g_last_us = (t1 >= t0) ? (t1 - t0) : 0;
        return BD_RET_ABSTAIN;
    }
    for (i = 0; i < nq; i++) {
        int idx = bd_find_term(g_qterm[i]);
        u32 pi, idf, weight;
        if (idx < 0)
            continue;
        idf = bd_idf(g_term[idx].df);
        weight = g_expm[i] ? 500u : 1000u;
        for (pi = 0; pi < g_term[idx].post_n; pi++) {
            u32 doc = g_post[g_term[idx].post_off + pi].doc;
            u32 tf = g_post[g_term[idx].post_off + pi].tf;
            u32 add = (idf * bd_tfw(tf) / 1000u) * weight / 1000u;
            if (bd_title_has(doc, g_qterm[i]))
                add += g_expm[i] ? 80u : 200u;
            g_score[doc] += add;
            if (!g_expm[i])
                g_matched[doc]++;
            else
                g_usedexp[doc]++;
        }
    }
    for (d = 0; d < g_ndoc; d++) {
        if (!g_score[d])
            continue;
        g_score[d] += g_matched[d] * 150u;
        g_tmp[nh].doc_id = g_doc[d].id;
        g_tmp[nh].score = g_score[d];
        g_tmp[nh].matched_terms = g_matched[d];
        g_tmp[nh].expanded = g_usedexp[d];
        bd_ncpy(g_tmp[nh].title, BD_RET_TITLE, g_doc[d].title);
        nh++;
    }
    if (!nh) {
        t1 = bd_now_us();
        g_last_us = (t1 >= t0) ? (t1 - t0) : 0;
        return BD_RET_ABSTAIN;
    }
    bd_sort_hits(g_tmp, nh);
    if (nh > k)
        nh = k;
    for (i = 0; i < nh; i++)
        hits[i] = g_tmp[i];
    *n = nh;
    t1 = bd_now_us();
    g_last_us = (t1 >= t0) ? (t1 - t0) : 0;
    return BD_RET_OK;
}

int gv3_bd_retrieve_lookup_term(const char *term, u32 *docs, u32 cap, u32 *n)
{
    char low[BD_RET_TERM];
    u32 i;
    int idx;
    if (n)
        *n = 0;
    if (!g_inited || !g_built || !term || !docs || !n || !cap)
        return BD_RET_INVALID;
    bd_ncpy(low, BD_RET_TERM, term);
    for (i = 0; low[i]; i++)
        low[i] = bd_low(low[i]);
    idx = bd_find_term(low);
    if (idx < 0)
        return BD_RET_ABSTAIN;
    for (i = 0; i < g_term[idx].post_n && i < cap; i++)
        docs[i] = g_doc[g_post[g_term[idx].post_off + i].doc].id;
    *n = (g_term[idx].post_n < cap) ? g_term[idx].post_n : cap;
    return *n ? BD_RET_OK : BD_RET_ABSTAIN;
}

int gv3_bd_retrieve_related(const char *term, char *out, u32 cap)
{
    char low[BD_RET_TERM];
    u32 i, n = 0;
    if (!out || cap < 2)
        return BD_RET_INVALID;
    out[0] = 0;
    if (!g_inited || !term || !term[0])
        return BD_RET_INVALID;
    bd_ncpy(low, BD_RET_TERM, term);
    for (i = 0; low[i]; i++)
        low[i] = bd_low(low[i]);
    for (i = 0; i < g_nrel; i++) {
        const char *other = 0;
        if (bd_eq(g_rel[i].a, low))
            other = g_rel[i].b;
        else if (bd_eq(g_rel[i].b, low))
            other = g_rel[i].a;
        if (!other)
            continue;
        if (n && n + 1u < cap)
            out[n++] = ',';
        while (*other && n + 1u < cap)
            out[n++] = *other++;
        out[n] = 0;
    }
    for (i = 0; i < g_nalias; i++) {
        const char *other = 0;
        if (bd_eq(g_alias[i].from, low))
            other = g_alias[i].to;
        else if (bd_eq(g_alias[i].to, low))
            other = g_alias[i].from;
        if (!other)
            continue;
        if (n && n + 1u < cap)
            out[n++] = ',';
        while (*other && n + 1u < cap)
            out[n++] = *other++;
        out[n] = 0;
    }
    return n ? BD_RET_OK : BD_RET_ABSTAIN;
}

int gv3_bd_retrieve_stats(Gv3BdRetStats *out)
{
    if (!out)
        return BD_RET_INVALID;
    out->docs = g_ndoc;
    out->terms = g_nterm;
    out->postings = g_npost;
    out->relations = g_nrel;
    out->aliases = g_nalias;
    out->built = g_built;
    out->last_query_us = g_last_us;
    out->corpus_fnv = g_corpus_fnv;
    return BD_RET_OK;
}

int gv3_bd_retrieve_embedding_required(void)
{
    return 0;
}

int gv3_bd_retrieve_external_ai_required(void)
{
    return 0;
}

int gv3_bd_retrieve_reasoning_performed(void)
{
    return 0;
}
