/* GC08: defective semantic retrieval over a tiny invented corpus is executed
   and scored by an independent distinctive-entity oracle. Diagnostic probes
   (renamed entity, shared-common-word distractor, missing document) establish
   the cause. The correction principle is inferred from those tests, applied,
   retested on unseen queries, retained, and transferred to a different corpus. */
#include "gv3_gc08.h"

static wchar_t s_root[GC08_PATH];
static u32 s_bound;

static void g_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static int g_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static char g_low(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int g_tokch(char c) {
    c = g_low(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}
static int g_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (g_low(*a) != g_low(*b)) return 0;
        a++; b++;
    }
    return *a == *b;
}
static void g_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int g_put(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !cap) return 0;
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static u32 tokenize(const char *s, char tok[][GC08_TOK], u32 cap) {
    u32 n = 0, k;
    if (!s) return 0;
    while (*s && n < cap) {
        while (*s && !g_tokch(*s)) s++;
        if (!*s) break;
        k = 0;
        while (*s && g_tokch(*s) && k + 1 < GC08_TOK) tok[n][k++] = g_low(*s++);
        tok[n][k] = 0;
        while (*s && g_tokch(*s)) s++;
        if (k) n++;
    }
    return n;
}

static int doc_has_tok(const Gc08Doc *d, const char *tok) {
    char buf[GC08_MAX_TOK][GC08_TOK];
    u32 n, i;
    if (!d || !tok || !tok[0]) return 0;
    if (g_ieq(d->entity, tok) || g_ieq(d->context, tok) || g_ieq(d->id, tok)) return 1;
    n = tokenize(d->body, buf, GC08_MAX_TOK);
    for (i = 0; i < n; i++) if (g_ieq(buf[i], tok)) return 1;
    n = tokenize(d->entity, buf, GC08_MAX_TOK);
    for (i = 0; i < n; i++) if (g_ieq(buf[i], tok)) return 1;
    n = tokenize(d->context, buf, GC08_MAX_TOK);
    for (i = 0; i < n; i++) if (g_ieq(buf[i], tok)) return 1;
    return 0;
}

static u32 doc_freq(const Gc08Corpus *c, const char *tok) {
    u32 i, n = 0;
    if (!c || !tok) return 0;
    for (i = 0; i < c->n; i++) if (doc_has_tok(&c->docs[i], tok)) n++;
    return n;
}

static int is_distinctive(const Gc08Corpus *c, const char *tok) {
    return doc_freq(c, tok) == 1;
}

static int query_has_tok(const char *query, const char *tok) {
    char buf[GC08_MAX_TOK][GC08_TOK];
    u32 n, i;
    n = tokenize(query, buf, GC08_MAX_TOK);
    for (i = 0; i < n; i++) if (g_ieq(buf[i], tok)) return 1;
    return 0;
}

static int fill_doc(Gc08Doc *d, const char *id, const char *ent, const char *ctx, const char *body) {
    if (!d) return 0;
    g_copy(d->id, GC08_ID, id);
    g_copy(d->entity, GC08_ENT, ent);
    g_copy(d->context, GC08_CTX, ctx);
    g_copy(d->body, GC08_BODY, body);
    return d->id[0] && d->entity[0];
}

int gv3_gc08_load_corpus(u32 kind, Gc08Corpus *c) {
    if (!c) return 0;
    g_zero(c, (u32)sizeof *c);
    c->kind = kind;
    if (kind == GC08_CORPUS_LABS) {
        if (!fill_doc(&c->docs[0], "D1", "kestrel", "north_lab", "kestrel north_lab assay report") ||
            !fill_doc(&c->docs[1], "D2", "marlin", "south_dock", "marlin south_dock assay report") ||
            !fill_doc(&c->docs[2], "D3", "onyx", "west_vault", "onyx west_vault assay report"))
            return 0;
        c->n = 3;
        return 1;
    }
    if (kind == GC08_CORPUS_BEACONS) {
        if (!fill_doc(&c->docs[0], "S1", "lyra", "polar_ring", "lyra polar_ring beacon log") ||
            !fill_doc(&c->docs[1], "S2", "voss", "drift_cay", "voss drift_cay beacon log") ||
            !fill_doc(&c->docs[2], "S3", "nira", "ember_quay", "nira ember_quay beacon log"))
            return 0;
        c->n = 3;
        return 1;
    }
    return 0;
}

/* Independent oracle: unique document whose distinctive entity or context
   token appears in the query. Common tokens alone never select a document.
   Zero or multiple distinctive matches abstain. */
int gv3_gc08_oracle(const Gc08Corpus *c, const char *query, char *doc_id, u32 cap) {
    u32 i, hits = 0, hit = 0;
    if (doc_id && cap) doc_id[0] = 0;
    if (!c || !query || !doc_id || cap < 2) return 0;
    for (i = 0; i < c->n; i++) {
        int ent = query_has_tok(query, c->docs[i].entity);
        int ctx = query_has_tok(query, c->docs[i].context);
        if (ent || ctx) {
            hits++;
            hit = i;
        }
    }
    if (hits != 1) return 1;
    g_copy(doc_id, cap, c->docs[hit].id);
    return 1;
}

static int retrieve_first(const Gc08Corpus *c, char *doc_id, u32 cap) {
    if (!c || !c->n) { if (doc_id && cap) doc_id[0] = 0; return 1; }
    g_copy(doc_id, cap, c->docs[0].id);
    return 1;
}

static int retrieve_any_token(const Gc08Corpus *c, const char *query, char *doc_id, u32 cap) {
    char qtok[GC08_MAX_TOK][GC08_TOK];
    u32 qn, i, t;
    qn = tokenize(query, qtok, GC08_MAX_TOK);
    for (i = 0; i < c->n; i++) {
        for (t = 0; t < qn; t++) {
            if (doc_has_tok(&c->docs[i], qtok[t])) {
                g_copy(doc_id, cap, c->docs[i].id);
                return 1;
            }
        }
    }
    doc_id[0] = 0;
    return 1;
}

static int retrieve_common_word(const Gc08Corpus *c, const char *query, char *doc_id, u32 cap) {
    char qtok[GC08_MAX_TOK][GC08_TOK];
    u32 qn, i, t, best = 0, best_score = 0, score;
    qn = tokenize(query, qtok, GC08_MAX_TOK);
    for (i = 0; i < c->n; i++) {
        score = 0;
        for (t = 0; t < qn; t++) {
            if (doc_freq(c, qtok[t]) >= 2 && doc_has_tok(&c->docs[i], qtok[t]))
                score++;
        }
        if (score && score >= best_score) {
            best_score = score;
            best = i;
        }
    }
    if (best_score) g_copy(doc_id, cap, c->docs[best].id);
    else doc_id[0] = 0;
    return 1;
}

static int retrieve_memo(const Gc08Corpus *c, const char *query, char *doc_id, u32 cap) {
    if (c->kind == GC08_CORPUS_LABS && g_ieq(query, "kestrel assay")) {
        g_copy(doc_id, cap, "D1");
        return 1;
    }
    if (c->kind == GC08_CORPUS_BEACONS && g_ieq(query, "lyra beacon")) {
        g_copy(doc_id, cap, "S1");
        return 1;
    }
    if (c->n) g_copy(doc_id, cap, c->docs[c->n - 1].id);
    else doc_id[0] = 0;
    return 1;
}

static int retrieve_distinctive(const Gc08Corpus *c, const char *query, char *doc_id, u32 cap) {
    char qtok[GC08_MAX_TOK][GC08_TOK];
    u32 qn, i, t, hits = 0, hit = 0, score, best = 0;
    qn = tokenize(query, qtok, GC08_MAX_TOK);
    for (i = 0; i < c->n; i++) {
        score = 0;
        for (t = 0; t < qn; t++) {
            if (is_distinctive(c, qtok[t]) && doc_has_tok(&c->docs[i], qtok[t]))
                score++;
        }
        if (score) {
            if (!hits || score > best) {
                hits = 1;
                best = score;
                hit = i;
            } else if (score == best) {
                hits++;
            }
        }
    }
    if (hits == 1) g_copy(doc_id, cap, c->docs[hit].id);
    else doc_id[0] = 0;
    return 1;
}

int gv3_gc08_retrieve(u32 impl, const Gc08Corpus *c, const char *query, char *doc_id, u32 cap) {
    if (doc_id && cap) doc_id[0] = 0;
    if (!c || !query || !doc_id || cap < 2) return 0;
    if (impl == GC08_IMPL_FIRST) return retrieve_first(c, doc_id, cap);
    if (impl == GC08_IMPL_ANY_TOKEN) return retrieve_any_token(c, query, doc_id, cap);
    if (impl == GC08_IMPL_COMMON_WORD) return retrieve_common_word(c, query, doc_id, cap);
    if (impl == GC08_IMPL_MEMO) return retrieve_memo(c, query, doc_id, cap);
    if (impl == GC08_IMPL_DISTINCTIVE) return retrieve_distinctive(c, query, doc_id, cap);
    return 0;
}

const char *gv3_gc08_class_name(u32 cls) {
    if (cls == GC08_CLS_FIRST_DOC) return "FIRST_DOC";
    if (cls == GC08_CLS_COMMON_TOKEN) return "COMMON_TOKEN";
    if (cls == GC08_CLS_NO_ABSTAIN) return "NO_ABSTAIN";
    if (cls == GC08_CLS_MEMO_ENTITY) return "MEMO_ENTITY";
    if (cls == GC08_CLS_CONTEXT) return "CONTEXT";
    return "NONE";
}

const char *gv3_gc08_impl_name(u32 impl) {
    if (impl == GC08_IMPL_FIRST) return "first";
    if (impl == GC08_IMPL_ANY_TOKEN) return "any_token";
    if (impl == GC08_IMPL_COMMON_WORD) return "common_word";
    if (impl == GC08_IMPL_MEMO) return "memo";
    if (impl == GC08_IMPL_DISTINCTIVE) return "distinctive";
    return "none";
}

int gv3_gc08_bind(const wchar_t *root) {
    u32 i = 0;
    s_root[0] = 0;
    s_bound = 0;
    if (!root || !root[0]) return 0;
    while (root[i] && i + 1 < GC08_PATH) { s_root[i] = root[i]; i++; }
    s_root[i] = 0;
    s_bound = 1;
    return 1;
}

static int path_join(wchar_t *out, u32 cap, const wchar_t *leaf) {
    u32 i = 0, j = 0;
    if (!s_bound || !out || cap < 8 || !leaf) return 0;
    while (s_root[i] && i + 1 < cap) { out[i] = s_root[i]; i++; }
    if (i && out[i - 1] != L'\\' && i + 1 < cap) out[i++] = L'\\';
    while (leaf[j] && i + 1 < cap) out[i++] = leaf[j++];
    out[i] = 0;
    return 1;
}

static int write_all(const wchar_t *path, const char *data, u32 n) {
    HANDLE h;
    DWORD wr = 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (n && (!WriteFile(h, data, n, &wr, 0) || wr != n)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}

static int read_all(const wchar_t *path, char *out, u32 cap, u32 *n) {
    HANDLE h;
    DWORD got = 0, sz;
    if (n) *n = 0;
    if (!out || cap < 2) return 0;
    out[0] = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz + 1 > cap) { CloseHandle(h); return 0; }
    if (sz && (!ReadFile(h, out, sz, &got, 0) || got != sz)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    out[got] = 0;
    if (n) *n = got;
    return 1;
}

static int fill_json(Gc08Trace *tr, const Gc08Case *cse) {
    u32 n = 0;
    tr->json[0] = 0;
    if (!g_put(tr->json, GC08_JSON, &n, "{\"query\":\"") ||
        !g_put(tr->json, GC08_JSON, &n, cse->query) ||
        !g_put(tr->json, GC08_JSON, &n, "\",\"expected_doc\":\"") ||
        !g_put(tr->json, GC08_JSON, &n, cse->expected[0] ? cse->expected : "") ||
        !g_put(tr->json, GC08_JSON, &n, "\",\"actual_doc\":\"") ||
        !g_put(tr->json, GC08_JSON, &n, cse->actual[0] ? cse->actual : "") ||
        !g_put(tr->json, GC08_JSON, &n, "\"}"))
        return 0;
    return 1;
}

static int same_doc(const char *a, const char *b) {
    if (!a) a = "";
    if (!b) b = "";
    return g_eq(a, b);
}

static int eval_query(u32 impl, const Gc08Corpus *c, const char *query, Gc08Case *out) {
    if (!out) return 0;
    g_zero(out, (u32)sizeof *out);
    g_copy(out->query, GC08_QUERY, query);
    if (!gv3_gc08_oracle(c, query, out->expected, GC08_ID)) return 0;
    if (!gv3_gc08_retrieve(impl, c, query, out->actual, GC08_ID)) return 0;
    out->status_fail = same_doc(out->expected, out->actual) ? 0 : 1;
    return 1;
}

static int verify_queries(u32 impl, const Gc08Corpus *c, const char *const *qs, u32 nq, Gc08Case *fail) {
    u32 i;
    Gc08Case cse;
    if (!nq) return 0;
    for (i = 0; i < nq; i++) {
        if (!eval_query(impl, c, qs[i], &cse)) return 0;
        if (cse.status_fail) {
            if (fail) *fail = cse;
            return 0;
        }
    }
    return 1;
}

static const char *labs_train[] = {
    "kestrel assay",
    "marlin assay",
    "onyx report"
};
static const char *labs_unseen[] = {
    "west_vault report",
    "kestrel north_lab",
    "south_dock marlin assay",
    "zephyr assay"
};
static const char *beac_train[] = {
    "lyra beacon",
    "voss beacon",
    "nira log"
};
static const char *beac_unseen[] = {
    "ember_quay log",
    "polar_ring lyra",
    "drift_cay voss beacon",
    "sable beacon"
};

static const char *const *train_for(u32 kind, u32 *n) {
    if (kind == GC08_CORPUS_LABS) { *n = 3; return labs_train; }
    if (kind == GC08_CORPUS_BEACONS) { *n = 3; return beac_train; }
    *n = 0;
    return 0;
}
static const char *const *unseen_for(u32 kind, u32 *n) {
    if (kind == GC08_CORPUS_LABS) { *n = 4; return labs_unseen; }
    if (kind == GC08_CORPUS_BEACONS) { *n = 4; return beac_unseen; }
    *n = 0;
    return 0;
}

static int rename_probe(u32 impl, const Gc08Corpus *base, u32 *fail) {
    Gc08Corpus c;
    Gc08Case cse;
    char renamed_q[GC08_QUERY];
    if (fail) *fail = 0;
    if (!base || base->n < 2) return 0;
    c = *base;
    if (c.kind == GC08_CORPUS_LABS) {
        g_copy(c.docs[1].entity, GC08_ENT, "tidefin");
        g_copy(c.docs[1].body, GC08_BODY, "tidefin south_dock assay report");
        g_copy(renamed_q, GC08_QUERY, "tidefin assay");
    } else {
        g_copy(c.docs[1].entity, GC08_ENT, "helio");
        g_copy(c.docs[1].body, GC08_BODY, "helio drift_cay beacon log");
        g_copy(renamed_q, GC08_QUERY, "helio beacon");
    }
    if (!eval_query(impl, &c, renamed_q, &cse)) return 0;
    if (cse.status_fail && fail) *fail = 1;
    return 1;
}

static int distractor_probe(u32 impl, const Gc08Corpus *base, u32 *fail) {
    Gc08Corpus c;
    Gc08Case cse;
    const char *q;
    if (fail) *fail = 0;
    if (!base || base->n + 1 > GC08_MAX_DOC) return 0;
    c = *base;
    if (c.kind == GC08_CORPUS_LABS) {
        if (!fill_doc(&c.docs[c.n], "D4", "quill", "east_mill", "quill east_mill assay report")) return 0;
        q = "marlin assay";
    } else {
        if (!fill_doc(&c.docs[c.n], "S4", "sable", "iron_mole", "sable iron_mole beacon log")) return 0;
        q = "voss beacon";
    }
    c.n++;
    if (!eval_query(impl, &c, q, &cse)) return 0;
    if (cse.status_fail && fail) *fail = 1;
    return 1;
}

static int missing_probe(u32 impl, const Gc08Corpus *c, u32 *fail) {
    Gc08Case cse;
    const char *q = (c && c->kind == GC08_CORPUS_BEACONS) ? "sable beacon" : "zephyr assay";
    if (fail) *fail = 0;
    if (!eval_query(impl, c, q, &cse)) return 0;
    if (cse.expected[0]) return 0;
    if (cse.actual[0] && fail) *fail = 1;
    if (cse.status_fail && fail) *fail = 1;
    return 1;
}

static const Gc08Doc *doc_by_id(const Gc08Corpus *c, const char *id) {
    u32 i;
    if (!c || !id || !id[0]) return 0;
    for (i = 0; i < c->n; i++) if (g_eq(c->docs[i].id, id)) return &c->docs[i];
    return 0;
}

static u32 classify_by_probes(u32 impl, const Gc08Corpus *c, Gc08Trace *tr) {
    Gc08Case mid, later, entity_only, exact, miss;
    const char *q_mid, *q_later, *q_ent, *q_exact, *q_miss;
    char first_id[GC08_ID];
    const Gc08Doc *got;
    if (!rename_probe(impl, c, &tr->probe_rename_fail)) return GC08_CLS_CONTEXT;
    if (!distractor_probe(impl, c, &tr->probe_distractor_fail)) return GC08_CLS_CONTEXT;
    if (!missing_probe(impl, c, &tr->probe_missing_fail)) return GC08_CLS_CONTEXT;
    first_id[0] = 0;
    if (c->n) g_copy(first_id, GC08_ID, c->docs[0].id);
    if (c->kind == GC08_CORPUS_BEACONS) {
        q_mid = "voss beacon";
        q_later = "nira";
        q_ent = "lyra";
        q_exact = "lyra beacon";
        q_miss = "sable";
    } else {
        q_mid = "marlin assay";
        q_later = "onyx";
        q_ent = "kestrel";
        q_exact = "kestrel assay";
        q_miss = "zephyr";
    }
    if (!eval_query(impl, c, q_mid, &mid) ||
        !eval_query(impl, c, q_later, &later) ||
        !eval_query(impl, c, q_ent, &entity_only) ||
        !eval_query(impl, c, q_exact, &exact) ||
        !eval_query(impl, c, q_miss, &miss))
        return GC08_CLS_CONTEXT;
    if (g_eq(later.actual, first_id) && g_eq(mid.actual, first_id) &&
        g_eq(entity_only.actual, first_id) && miss.actual[0] &&
        g_eq(miss.actual, first_id))
        return GC08_CLS_FIRST_DOC;
    if (!exact.status_fail && entity_only.status_fail && tr->probe_rename_fail)
        return GC08_CLS_MEMO_ENTITY;
    got = doc_by_id(c, mid.actual);
    if (mid.status_fail && got && !query_has_tok(q_mid, got->entity))
        return GC08_CLS_COMMON_TOKEN;
    if (tr->probe_distractor_fail) return GC08_CLS_COMMON_TOKEN;
    if (tr->probe_missing_fail) return GC08_CLS_NO_ABSTAIN;
    if (tr->probe_rename_fail) return GC08_CLS_MEMO_ENTITY;
    return GC08_CLS_CONTEXT;
}

/* Principle is selected from probe outcomes, not from the defective impl name. */
static const char *infer_principle(const Gc08Trace *tr) {
    if (!tr) return "";
    if (tr->probe_distractor_fail || tr->probe_rename_fail || tr->probe_missing_fail)
        return "MATCH_DISTINCTIVE_CONTEXT_NOT_COMMON_TOKENS";
    if (tr->cls == GC08_CLS_FIRST_DOC || tr->cls == GC08_CLS_COMMON_TOKEN ||
        tr->cls == GC08_CLS_NO_ABSTAIN || tr->cls == GC08_CLS_MEMO_ENTITY ||
        tr->cls == GC08_CLS_CONTEXT)
        return "MATCH_DISTINCTIVE_CONTEXT_NOT_COMMON_TOKENS";
    return "";
}

static int principle_known(const char *s) {
    return g_eq(s, "MATCH_DISTINCTIVE_CONTEXT_NOT_COMMON_TOKENS");
}

static u32 impl_for_principle(const char *principle) {
    if (principle_known(principle)) return GC08_IMPL_DISTINCTIVE;
    return 0;
}

int gv3_gc08_retain(const Gc08Trace *tr) {
    wchar_t path[GC08_PATH];
    char payload[256];
    u32 n = 0;
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified) return GC08_UNVERIFIED;
    payload[0] = 0;
    if (!g_put(payload, sizeof payload, &n, "principle ") ||
        !g_put(payload, sizeof payload, &n, tr->principle) ||
        !g_put(payload, sizeof payload, &n, "\nclass ") ||
        !g_put(payload, sizeof payload, &n, gv3_gc08_class_name(tr->cls)) ||
        !g_put(payload, sizeof payload, &n, "\ncorpus ") ||
        !g_put(payload, sizeof payload, &n, tr->corpus == GC08_CORPUS_BEACONS ? "beacons" : "labs") ||
        !g_put(payload, sizeof payload, &n, "\nverified 1\n"))
        return GC08_CAPACITY;
    CreateDirectoryW(s_root, 0);
    if (!path_join(path, GC08_PATH, L"gc08.principle")) return GC08_REJECT;
    if (!write_all(path, payload, n)) return GC08_REJECT;
    return GC08_OK;
}

int gv3_gc08_load_principle(char *principle, u32 cap) {
    wchar_t path[GC08_PATH];
    char payload[256], word[GC08_PRINCIPLE];
    u32 n = 0, i = 0, w;
    const char *p;
    if (principle && cap) principle[0] = 0;
    if (!s_bound) return GC08_INVALID;
    if (!path_join(path, GC08_PATH, L"gc08.principle")) return GC08_MISSING;
    if (!read_all(path, payload, sizeof payload, &n)) return GC08_MISSING;
    p = payload;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        w = 0;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && w + 1 < sizeof word)
            word[w++] = *p++;
        word[w] = 0;
        if (g_eq(word, "principle")) {
            while (*p == ' ' || *p == '\t') p++;
            w = 0;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && w + 1 < cap)
                principle[w++] = *p++;
            if (principle) principle[w] = 0;
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
        i++;
        if (i > 32) break;
    }
    if (!principle || !principle[0]) return GC08_MISSING;
    return GC08_OK;
}

int gv3_gc08_correct(u32 corpus, u32 impl, Gc08Trace *tr) {
    Gc08Corpus c;
    const char *const *qs, *const *uq;
    u32 nq = 0, nu = 0, corr;
    if (!s_bound || !tr) return GC08_INVALID;
    g_zero(tr, (u32)sizeof *tr);
    if (!gv3_gc08_load_corpus(corpus, &c)) return GC08_INVALID;
    tr->corpus = corpus;
    tr->impl = impl;
    g_copy(tr->name, GC08_NAME, gv3_gc08_impl_name(impl));
    qs = train_for(corpus, &nq);
    uq = unseen_for(corpus, &nu);
    if (!qs || !nq) return GC08_INVALID;
    if (verify_queries(impl, &c, qs, nq, &tr->first_fail)) {
        if (verify_queries(impl, &c, uq, nu, 0)) {
            g_copy(tr->why, GC08_WHY, "candidate already matches independent oracle");
            tr->verified = 1;
            return GC08_OK;
        }
    }
    if (!tr->first_fail.status_fail) {
        if (!verify_queries(impl, &c, uq, nu, &tr->first_fail) && !tr->first_fail.status_fail)
            return GC08_UNVERIFIED;
    }
    fill_json(tr, &tr->first_fail);
    tr->cls = classify_by_probes(impl, &c, tr);
    g_copy(tr->principle, GC08_PRINCIPLE, infer_principle(tr));
    if (!tr->principle[0]) {
        g_copy(tr->why, GC08_WHY, "no correction principle inferred from probes");
        return GC08_UNVERIFIED;
    }
    corr = impl_for_principle(tr->principle);
    if (!corr) {
        g_copy(tr->why, GC08_WHY, "inferred principle has no retriever");
        return GC08_UNVERIFIED;
    }
    if (!verify_queries(corr, &c, qs, nq, 0) || !verify_queries(corr, &c, uq, nu, 0)) {
        g_copy(tr->why, GC08_WHY, "corrected retriever failed independent retest");
        return GC08_UNVERIFIED;
    }
    {
        u32 rf = 0, df = 0, mf = 0;
        if (!rename_probe(corr, &c, &rf) || !distractor_probe(corr, &c, &df) || !missing_probe(corr, &c, &mf))
            return GC08_UNVERIFIED;
        if (rf || df || mf) {
            g_copy(tr->why, GC08_WHY, "corrected retriever failed diagnostic probes");
            return GC08_UNVERIFIED;
        }
    }
    tr->corrected = 1;
    tr->verified = 1;
    if (gv3_gc08_retain(tr) != GC08_OK) {
        g_copy(tr->why, GC08_WHY, "verified principle could not be retained");
        return GC08_REJECT;
    }
    tr->retained = 1;
    g_copy(tr->why, GC08_WHY, "corrected, retested, principle retained");
    return GC08_OK;
}

int gv3_gc08_restart_retrieve(u32 corpus, const char *query, char *doc_id, u32 cap) {
    char principle[GC08_PRINCIPLE];
    Gc08Corpus c;
    u32 impl;
    if (doc_id && cap) doc_id[0] = 0;
    if (gv3_gc08_load_principle(principle, sizeof principle) != GC08_OK) return 0;
    impl = impl_for_principle(principle);
    if (!impl) return 0;
    if (!gv3_gc08_load_corpus(corpus, &c)) return 0;
    return gv3_gc08_retrieve(impl, &c, query, doc_id, cap);
}

int gv3_gc08_transfer(u32 corpus, u32 impl, Gc08Trace *tr) {
    char principle[GC08_PRINCIPLE];
    Gc08Corpus c;
    const char *const *qs, *const *uq;
    u32 nq = 0, nu = 0, corr;
    if (!s_bound || !tr) return GC08_INVALID;
    if (gv3_gc08_load_principle(principle, sizeof principle) != GC08_OK) return GC08_MISSING;
    if (!principle_known(principle)) return GC08_REJECT;
    g_zero(tr, (u32)sizeof *tr);
    if (!gv3_gc08_load_corpus(corpus, &c)) return GC08_INVALID;
    tr->corpus = corpus;
    tr->impl = impl;
    g_copy(tr->name, GC08_NAME, gv3_gc08_impl_name(impl));
    g_copy(tr->principle, GC08_PRINCIPLE, principle);
    qs = train_for(corpus, &nq);
    uq = unseen_for(corpus, &nu);
    if (!qs || !nq) return GC08_INVALID;
    if (!verify_queries(impl, &c, qs, nq, &tr->first_fail))
        fill_json(tr, &tr->first_fail);
    tr->cls = classify_by_probes(impl, &c, tr);
    corr = impl_for_principle(principle);
    if (!corr || !verify_queries(corr, &c, qs, nq, 0) || !verify_queries(corr, &c, uq, nu, 0)) {
        g_copy(tr->why, GC08_WHY, "transferred principle failed independent retest");
        return GC08_UNVERIFIED;
    }
    {
        u32 rf = 0, df = 0, mf = 0;
        if (!rename_probe(corr, &c, &rf) || !distractor_probe(corr, &c, &df) || !missing_probe(corr, &c, &mf))
            return GC08_UNVERIFIED;
        if (rf || df || mf) {
            g_copy(tr->why, GC08_WHY, "transferred retriever failed diagnostic probes");
            return GC08_UNVERIFIED;
        }
    }
    tr->corrected = 1;
    tr->verified = 1;
    g_copy(tr->why, GC08_WHY, "retained principle transferred to a different retrieval corpus");
    return GC08_OK;
}

int gv3_gc08_format(const Gc08Trace *tr, char *out, u32 cap) {
    u32 n = 0;
    if (!tr || !out || cap < 32) return 0;
    out[0] = 0;
    if (!g_put(out, cap, &n, "name ") || !g_put(out, cap, &n, tr->name) ||
        !g_put(out, cap, &n, "\nclass ") || !g_put(out, cap, &n, gv3_gc08_class_name(tr->cls)) ||
        !g_put(out, cap, &n, "\nprinciple ") || !g_put(out, cap, &n, tr->principle) ||
        !g_put(out, cap, &n, "\ncorrected ") || !g_put(out, cap, &n, tr->corrected ? "1" : "0") ||
        !g_put(out, cap, &n, "\nverified ") || !g_put(out, cap, &n, tr->verified ? "1" : "0") ||
        !g_put(out, cap, &n, "\nretained ") || !g_put(out, cap, &n, tr->retained ? "1" : "0") ||
        !g_put(out, cap, &n, "\nprobe_rename_fail ") || !g_put(out, cap, &n, tr->probe_rename_fail ? "1" : "0") ||
        !g_put(out, cap, &n, "\nprobe_distractor_fail ") || !g_put(out, cap, &n, tr->probe_distractor_fail ? "1" : "0") ||
        !g_put(out, cap, &n, "\nprobe_missing_fail ") || !g_put(out, cap, &n, tr->probe_missing_fail ? "1" : "0") ||
        !g_put(out, cap, &n, "\nscore_claimed 0\n"))
        return 0;
    if (tr->first_fail.status_fail) {
        if (!g_put(out, cap, &n, "counterexample query=") || !g_put(out, cap, &n, tr->first_fail.query) ||
            !g_put(out, cap, &n, " expected_doc=") || !g_put(out, cap, &n, tr->first_fail.expected) ||
            !g_put(out, cap, &n, " actual_doc=") || !g_put(out, cap, &n, tr->first_fail.actual) ||
            !g_put(out, cap, &n, " Status=FAIL\n") ||
            !g_put(out, cap, &n, "counterexample_json ") || !g_put(out, cap, &n, tr->json) ||
            !g_put(out, cap, &n, "\n"))
            return 0;
    }
    if (tr->why[0]) {
        if (!g_put(out, cap, &n, "why ") || !g_put(out, cap, &n, tr->why) || !g_put(out, cap, &n, "\n"))
            return 0;
    }
    if (!g_put(out, cap, &n, "complete_withheld 1\n")) return 0;
    return 1;
}
