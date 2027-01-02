/* Ollama model store digestion and persistent bounded-budget document-level RAG.
   Kernel32 only, zero CRT. Never modifies model weight blobs.
   RAG index is a prebuilt hash-bucket inverted index persisted to disk; queries
   never rescan chunk text (RAG_CONTEXT_RESCAN=0). */
#include "gv3_ollama_rag.h"
#include "gv3_sem_facts.h"
#include "gv3_intel.h"
#include "gv3_acquire.h"
#include "gv3_skill_memory.h"
#include "gv3_retention_ledger.h"
#include "gv3_rcad.h"
#include "gv3_xform.h"

#define RAG_CORPUS_CAP   (24u * 1024u * 1024u)
#define RAG_MAX_CHUNKS   4096u
#define RAG_MAX_FILES    8192u
#define RAG_MAX_TERM     40u
#define RAG_MAX_QTERMS   24u
#define RAG_VOCAB_SIZE   32768u   /* power of 2 */
#define RAG_POSTS_PER_TERM 256u
#define RAG_RETAIN_MAX   52428800ull

typedef struct {
    u32 source_id;
    u32 start_off;
    u32 text_len;
    u32 line_no;
} RagChunk;

/* Fixed-size hash slot: stores top posting (chunk_id, tf) pairs inline, so lookup is O(1)
   with zero rescan of chunk text. Collisions chain via overflow slots in the same table. */
typedef struct {
    u32 chunk_id;
    u32 tf;
    u32 next;
} RagPost;

typedef struct {
    u32 used;
    u32 hash;
    char word[RAG_MAX_TERM];
    u32 df;
    u32 head_post;   /* index+1 into s_posts (0 = none) */
    u32 count;       /* total postings stored for this term */
} RagSlot;

static wchar_t s_rag_root[MAX_PATH];
static wchar_t s_meta_path[MAX_PATH];
static int s_defer_persist = 0;
static wchar_t s_corp_path[MAX_PATH];
static wchar_t s_src_path[MAX_PATH];
static wchar_t s_idx_path[MAX_PATH];
static int s_bound = 0;
static int s_loaded_disk = 0;

static RagChunk *s_chunks = 0;
static u32 s_nchunks = 0, s_cap_chunks = 0;
static char (*s_sources)[GV3_RAG_SRC_BYTES] = 0;
static u32 s_nsources = 0, s_cap_sources = 0;
static char *s_corpus = 0;
static u32 s_ncorpus = 0, s_corpus_alloc = 0;
static u32 s_nfiles = 0;

static RagSlot *s_table = 0;          /* size RAG_VOCAB_SIZE */
static RagPost *s_posts = 0;          /* pool of postings */
static u32 s_nposts = 0, s_cap_posts = 0;
static u32 s_used_slots = 0;

static char s_persona[8192];
static int s_persona_loaded = 0;
static int s_budget_full = 0;
static int s_dirty = 0;
static u32 s_rejected_writes = 0;
static u32 s_last_index_rescan_count = 0; /* chunk-body scans during query/answer (always 0; post-filter uses hit->text only) */

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int is_alnum_c(char c) { char l = lowc(c); return (l >= 'a' && l <= 'z') || (l >= '0' && l <= '9'); }
static u32 slen_c(const char *s) { u32 n = 0; while (s && s[n]) n++; return n; }
static void zcopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void zcat(char *d, u32 cap, const char *s) {
    u32 n = slen_c(d), i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && n + 1 < cap) { d[n++] = s[i++]; }
    d[n] = 0;
}
static void zcatn(char *d, u32 cap, const char *s, u32 count) {
    u32 o = slen_c(d), i;
    if (!d || !cap) return;
    for (i = 0; s && s[i] && i < count && o + 1 < cap; i++) d[o++] = s[i];
    d[o] = 0;
}
static int contains_ci(const char *hay, const char *needle) {
    u32 i, j, hl = slen_c(hay), nl = slen_c(needle);
    if (!hay || !needle || !nl || nl > hl) return 0;
    for (i = 0; i + nl <= hl; i++) {
        for (j = 0; j < nl; j++) if (lowc(hay[i + j]) != lowc(needle[j])) break;
        if (j == nl) return 1;
    }
    return 0;
}
static void putu(char *d, u32 cap, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    zcat(d, cap, t + i);
}

static u32 hash_word(const char *w) {
    u32 h = 2166136261u, i;
    for (i = 0; w[i]; i++) { h ^= (u8)w[i]; h *= 16777619u; }
    return h ? h : 1u;
}

static int mkdirs_w(const wchar_t *p) {
    wchar_t tmp[MAX_PATH];
    u32 i = 0;
    while (p[i] && i + 1 < MAX_PATH) { tmp[i] = p[i]; i++; }
    tmp[i] = 0;
    for (i = 0; tmp[i]; i++) {
        if (tmp[i] == L'\\' && i > 2) {
            wchar_t save = tmp[i];
            tmp[i] = 0;
            CreateDirectoryW(tmp, 0);
            tmp[i] = save;
        }
    }
    CreateDirectoryW(tmp, 0);
    return GetFileAttributesW(tmp) != INVALID_FILE_ATTRIBUTES;
}

static void join_w(wchar_t *dst, u32 capw, const wchar_t *a, const char *b) {
    u32 i = 0, o = 0;
    while (a && a[i] && i + 1 < capw) { dst[i] = a[i]; i++; o = i; }
    if (o && dst[o - 1] != L'\\' && o + 1 < capw) dst[o++] = L'\\';
    for (u32 k = 0; b[k] && o + 1 < capw; k++) dst[o++] = (wchar_t)(u8)b[k];
    dst[o] = 0;
}

static int ensure_bound(const wchar_t *mind_root) {
    wchar_t d[MAX_PATH];
    u32 i = 0;
    if (mind_root && mind_root[0]) {
        while (mind_root[i] && i + 1 < MAX_PATH) { s_rag_root[i] = mind_root[i]; i++; }
        s_rag_root[i] = 0;
    }
    if (!s_rag_root[0]) return 0;
    join_w(d, MAX_PATH, s_rag_root, "rag");
    if (!mkdirs_w(d)) return 0;
    join_w(s_meta_path, MAX_PATH, d, "rag_meta.txt");
    join_w(s_corp_path, MAX_PATH, d, "rag_corpus.bin");
    join_w(s_src_path, MAX_PATH, d, "rag_sources.txt");
    join_w(s_idx_path, MAX_PATH, d, "rag_index.bin");
    s_bound = 1;
    gv3_retention_bind(mind_root);
    return 1;
}

static u32 source_id_for(const char *src) {
    u32 i;
    for (i = 0; i < s_nsources; i++) if (gv_eq(s_sources[i], src)) return i;
    if (s_nsources >= RAG_MAX_FILES) return 0xFFFFFFFFu;
    if (s_nsources >= s_cap_sources) {
        u32 nc = s_cap_sources * 2;
        char (*ns)[GV3_RAG_SRC_BYTES] = (char (*)[GV3_RAG_SRC_BYTES])gv_alloc((u64)nc * GV3_RAG_SRC_BYTES);
        if (!ns) return 0xFFFFFFFFu;
        for (i = 0; i < s_nsources; i++) zcopy(ns[i], GV3_RAG_SRC_BYTES, s_sources[i]);
        gv_free(s_sources); s_sources = ns; s_cap_sources = nc;
    }
    zcopy(s_sources[s_nsources], GV3_RAG_SRC_BYTES, src);
    return s_nsources++;
}

static u64 rag_file_bytes(const wchar_t *path) {
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!path || !GetFileAttributesExW(path, GetFileExInfoStandard, &fa)) return 0;
    return ((u64)fa.nFileSizeHigh << 32) | (u64)fa.nFileSizeLow;
}

static u64 rag_disk_bytes(void) {
    u64 disk = rag_file_bytes(s_meta_path) + rag_file_bytes(s_corp_path) + rag_file_bytes(s_src_path) + rag_file_bytes(s_idx_path);
    return disk ? disk : ((u64)s_ncorpus + (u64)s_nchunks * 24ull + (u64)s_nsources * 120ull + (u64)s_used_slots * 64ull + (u64)s_nposts * 16ull);
}

/* Estimated persisted footprint of the current in-memory RAG state if flushed to disk. */
static u64 rag_est_persisted_bytes(void) {
    u64 idx_bytes = 32;
    for (u32 i = 0; i < RAG_VOCAB_SIZE; i++) if (s_table[i].used) {
        u32 c = s_table[i].count;
        if (c > RAG_POSTS_PER_TERM) c = RAG_POSTS_PER_TERM;
        idx_bytes += 48ull + (u64)c * 8ull;
    }
    u64 meta_bytes = 256 + (u64)s_nchunks * 40ull;
    u64 src_bytes = 64 + (u64)s_nsources * (GV3_RAG_SRC_BYTES + 2);
    return (u64)s_ncorpus + idx_bytes + meta_bytes + src_bytes;
}

static int atomic_write_w(const wchar_t *target, const void *data, u32 len) {
    wchar_t tmp[MAX_PATH];
    u32 i = 0;
    while (target[i] && i + 5 < MAX_PATH) { tmp[i] = target[i]; i++; }
    const wchar_t *ext = L".tmp";
    for (u32 q = 0; ext[q]; q++) tmp[i++] = ext[q];
    tmp[i] = 0;
    int ok = gv_write(tmp, data, len);
    if (ok) {
        ok = MoveFileExW(tmp, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
    }
    if (!ok) DeleteFileW(tmp);
    return ok;
}

static int rag_budget_ok(void) {
    u64 old_rag = rag_disk_bytes();
    u64 new_est = rag_est_persisted_bytes();
    if (s_ncorpus > RAG_CORPUS_CAP) return 0;
    return gv3_retention_can_replace(old_rag, new_est);
}

static void wr_u32le(u8 *p, u32 v) { p[0] = (u8)(v & 0xFF); p[1] = (u8)((v >> 8) & 0xFF); p[2] = (u8)((v >> 16) & 0xFF); p[3] = (u8)((v >> 24) & 0xFF); }
static u32 rd_u32le(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }

/* Persist compactly: store used vocab slots and their postings so disk stays small. */
static int persist_all(void) {
    if (!s_bound) return 0;
    if (s_defer_persist) { s_dirty = 1; return 1; }
    if (!rag_budget_ok()) {
        s_budget_full = 1;
        s_rejected_writes++;
        return 0;
    }
    u32 cap_src = s_nsources * (GV3_RAG_SRC_BYTES + 2) + 64;
    char *sb = (char *)gv_alloc(cap_src);
    if (!sb) return 0;
    sb[0] = 0;
    zcat(sb, cap_src, "GSRC3\n");
    for (u32 i = 0; i < s_nsources; i++) { zcat(sb, cap_src, s_sources[i]); zcat(sb, cap_src, "\n"); }
    int ok1 = atomic_write_w(s_src_path, sb, gv_len(sb));
    gv_free(sb);
    if (!ok1) return 0;
    if (!atomic_write_w(s_corp_path, s_corpus, s_ncorpus)) return 0;

    /* Count actual chain lengths so header count and serialized bytes match exactly. */
    u32 used = 0;
    u64 tot = 32;
    for (u32 i = 0; i < RAG_VOCAB_SIZE; i++) if (s_table[i].used) {
        u32 actual = 0;
        for (u32 pi = s_table[i].head_post; pi; pi = s_posts[pi - 1].next) {
            if (++actual > RAG_POSTS_PER_TERM) break;
        }
        used++;
        tot += 48ull + (u64)actual * 8ull;
    }
    s_used_slots = used;
    u8 *ib = (u8 *)gv_alloc((u32)(tot + 64));
    if (!ib) return 0;
    u32 p = 0;
    wr_u32le(ib + p, 0x47524147u); p += 4;
    wr_u32le(ib + p, 0x49583234u); p += 4; /* IX24 */
    wr_u32le(ib + p, s_nchunks); p += 4;
    wr_u32le(ib + p, used); p += 4;
    wr_u32le(ib + p, (u32)(s_nposts)); p += 4;
    wr_u32le(ib + p, 0); p += 4; wr_u32le(ib + p, 0); p += 4; wr_u32le(ib + p, 0); p += 4;

    for (u32 i = 0; i < RAG_VOCAB_SIZE; i++) {
        if (!s_table[i].used) continue;
        for (u32 q = 0; q < RAG_MAX_TERM; q++) ib[p++] = (u8)s_table[i].word[q];
        u32 actual = 0;
        for (u32 pi = s_table[i].head_post; pi && actual < RAG_POSTS_PER_TERM; pi = s_posts[pi - 1].next) actual++;
        wr_u32le(ib + p, s_table[i].df); p += 4;
        wr_u32le(ib + p, actual); p += 4;
        u32 q = 0;
        for (u32 pi = s_table[i].head_post; pi && q < actual; pi = s_posts[pi - 1].next, q++) {
            u32 idx = pi - 1;
            wr_u32le(ib + p, s_posts[idx].chunk_id); p += 4;
            wr_u32le(ib + p, s_posts[idx].tf); p += 4;
        }
    }
    int ok3 = atomic_write_w(s_idx_path, ib, p);
    gv_free(ib);

    u32 mc = 256 + s_nchunks * 40;
    char *mb = (char *)gv_alloc(mc);
    int ok4 = 0;
    if (mb) {
        mb[0] = 0;
        zcat(mb, mc, "GRAG3\nchunks "); putu(mb, mc, s_nchunks);
        zcat(mb, mc, "\nsources "); putu(mb, mc, s_nsources);
        zcat(mb, mc, "\nfiles "); putu(mb, mc, s_nfiles);
        zcat(mb, mc, "\nindex_slots "); putu(mb, mc, used);
        zcat(mb, mc, "\nindex_posts "); putu(mb, mc, s_nposts); zcat(mb, mc, "\n");
        for (u32 i = 0; i < s_nchunks; i++) {
            putu(mb, mc, s_chunks[i].source_id); zcat(mb, mc, " ");
            putu(mb, mc, s_chunks[i].start_off); zcat(mb, mc, " ");
            putu(mb, mc, s_chunks[i].text_len); zcat(mb, mc, " ");
            putu(mb, mc, s_chunks[i].line_no); zcat(mb, mc, "\n");
        }
        ok4 = atomic_write_w(s_meta_path, mb, gv_len(mb));
        gv_free(mb);
    }
    if (ok3 && ok4) { s_dirty = 0; s_budget_full = 0; s_loaded_disk = 1; }
    return ok3 && ok4;
}

static int is_stopword(const char *w) {
    static const char *const sw[] = {
        "the", "a", "an", "is", "are", "was", "were", "be", "to", "of", "in", "on", "at",
        "for", "and", "or", "with", "by", "as", "that", "this", "it", "from", "what",
        "which", "who", "how", "why", "when", "where", "do", "does", "did", "can", "you",
        "tell", "me", "about", "please", "explain", "list", "give", "there", "their", 0
    };
    int i;
    for (i = 0; sw[i]; i++) if (gv_eq(w, sw[i])) return 1;
    return 0;
}

static u32 extract_terms(const char *text, u32 n, char words[][RAG_MAX_TERM], u32 maxw, int filter_stop) {
    u32 i = 0, nw = 0;
    while (i < n && nw < maxw) {
        while (i < n && !is_alnum_c(text[i])) i++;
        if (i >= n) break;
        u32 s = i;
        while (i < n && (is_alnum_c(text[i]) || text[i] == '_')) i++;
        u32 e = i;
        char w[RAG_MAX_TERM];
        u32 k = 0;
        for (u32 j = s; j < e && k + 1 < RAG_MAX_TERM; j++) if (text[j] != '_') w[k++] = lowc(text[j]);
        w[k] = 0;
        if (k >= 2 && !(filter_stop && is_stopword(w)) && nw < maxw) zcopy(words[nw++], RAG_MAX_TERM, w);
        u32 t0 = s;
        for (u32 j = s; j <= e && nw < maxw; j++) {
            int bnd = (j == e) || (j < e && text[j] == '_') || (j < e && j > t0 && text[j] >= 'A' && text[j] <= 'Z' && text[j-1] >= 'a' && text[j-1] <= 'z');
            if (bnd) {
                char sw[RAG_MAX_TERM];
                u32 kk = 0;
                for (u32 q = t0; q < j && kk + 1 < RAG_MAX_TERM; q++) if (is_alnum_c(text[q])) sw[kk++] = lowc(text[q]);
                sw[kk] = 0;
                if (kk >= 2 && kk < k && !(filter_stop && is_stopword(sw))) {
                    int dup = 0;
                    for (u32 z = 0; z < nw; z++) if (gv_eq(words[z], sw)) dup = 1;
                    if (!dup) zcopy(words[nw++], RAG_MAX_TERM, sw);
                }
                t0 = j + 1;
            }
        }
    }
    return nw;
}

static void post_add_word(u32 slot_idx, u32 chunk_id, u32 tf) {
    RagSlot *s = &s_table[slot_idx];
    if (!s || chunk_id >= s_nchunks) return;
    for (u32 pi = s->head_post; pi; ) {
        u32 idx = pi - 1;
        if (s_posts[idx].chunk_id == chunk_id) {
            if (s_posts[idx].tf < 65535) s_posts[idx].tf = s_posts[idx].tf + tf;
            return;
        }
        pi = s_posts[idx].next;
    }
    if (s->count >= RAG_POSTS_PER_TERM) return;
    if (s_nposts >= s_cap_posts) {
        u32 nc = s_cap_posts * 2;
        RagPost *np = (RagPost *)gv_alloc(sizeof(RagPost) * nc);
        if (!np) return;
        for (u32 i = 0; i < s_nposts; i++) np[i] = s_posts[i];
        gv_free(s_posts); s_posts = np; s_cap_posts = nc;
    }
    s->count++;
    u32 idx = s_nposts++;
    s_posts[idx].chunk_id = chunk_id;
    s_posts[idx].tf = tf > 65535 ? 65535u : (tf ? tf : 1u);
    s_posts[idx].next = s->head_post;
    s->head_post = idx + 1;
}

static void index_chunk(u32 ci) {
    char buf[2048];
    u32 tl = s_chunks[ci].text_len;
    if (tl > 1400) tl = 1400;
    for (u32 q = 0; q < tl; q++) buf[q] = s_corpus[s_chunks[ci].start_off + q];
    const char *src = s_sources[s_chunks[ci].source_id];
    u32 sl = slen_c(src);
    if (tl + sl + 2 < sizeof buf) {
        buf[tl++] = ' ';
        for (u32 q = 0; q < sl; q++) buf[tl++] = src[q];
    }
    buf[tl] = 0;
    char words[512][RAG_MAX_TERM];
    u32 nw = extract_terms(buf, tl, words, 512, 0);

    /* Count tf per unique word in this chunk */
    for (u32 i = 0; i < nw; i++) {
        int seen_before = 0;
        u32 cnt = 0;
        for (u32 j = 0; j <= i; j++) if (gv_eq(words[j], words[i])) { if (j < i) seen_before = 1; cnt++; }
        if (seen_before) continue;

        /* Also record partial identifier prefix for model names like bigdaddyg vs bigdaddygnative */
        const char *w = words[i];
        u32 wh = hash_word(w) & (RAG_VOCAB_SIZE - 1);
        u32 hops = 0;
        while (s_table[wh].used && s_table[wh].hash != hash_word(w) && hops < RAG_VOCAB_SIZE) {
            wh = (wh + 1) & (RAG_VOCAB_SIZE - 1);
            hops++;
        }
        if (hops >= RAG_VOCAB_SIZE) continue;
        if (!s_table[wh].used) {
            if (s_used_slots >= RAG_VOCAB_SIZE - 64) continue;
            s_table[wh].used = 1;
            s_table[wh].hash = hash_word(w);
            zcopy(s_table[wh].word, RAG_MAX_TERM, w);
            s_used_slots++;
        }
        s_table[wh].df++;
        post_add_word(wh, ci, cnt);

        /* Index 6-char prefix too for long compound names so prefix queries match */
        if (slen_c(w) >= 10 && w[0] >= 'a' && w[0] <= 'z') {
            char pw[8];
            for (int q = 0; q < 6; q++) pw[q] = w[q];
            pw[6] = 0;
            u32 ph = hash_word(pw) & (RAG_VOCAB_SIZE - 1);
            u32 phops = 0;
            while (s_table[ph].used && s_table[ph].hash != hash_word(pw) && phops < RAG_VOCAB_SIZE) {
                ph = (ph + 1) & (RAG_VOCAB_SIZE - 1);
                phops++;
            }
            if (phops >= RAG_VOCAB_SIZE) continue;
            if (!s_table[ph].used) {
                s_table[ph].used = 1;
                s_table[ph].hash = hash_word(pw);
                zcopy(s_table[ph].word, RAG_MAX_TERM, pw);
                s_used_slots++;
            }
            s_table[ph].df++;
            post_add_word(ph, ci, 1);
        }
    }
}

static int load_all_from_disk(void) {
    u32 n = 0;
    char *meta = gv_read(s_meta_path, 65536, &n);
    if (!meta || !gv_starts(meta, "GRAG3\n")) { if (meta) gv_free(meta); return 0; }
    u32 mn = 0, ms = 0, mf = 0, mused = 0;
    {
        char *p = meta, *line;
        gv_line(&p);
        line = gv_line(&p); if (line && gv_starts(line, "chunks ")) { u64 v = 0; gv_u64(line + 7, &v); mn = (u32)v; }
        line = gv_line(&p); if (line && gv_starts(line, "sources ")) { u64 v = 0; gv_u64(line + 8, &v); ms = (u32)v; }
        line = gv_line(&p); if (line && gv_starts(line, "files ")) { u64 v = 0; gv_u64(line + 6, &v); mf = (u32)v; }
        line = gv_line(&p); if (line && gv_starts(line, "index_slots ")) { u64 v = 0; gv_u64(line + 12, &v); mused = (u32)v; }
        gv_free(meta);
    }
    if (!mn || mn > RAG_MAX_CHUNKS || !ms || ms > RAG_MAX_FILES || mused >= RAG_VOCAB_SIZE) return 0;

    u32 stn = 0;
    char *st = gv_read(s_src_path, 16u * 1024u * 1024u, &stn);
    if (st) {
        char *sp = st, *sl;
        gv_line(&sp);
        while ((sl = gv_line(&sp)) != 0 && s_nsources < ms) {
            if (!sl[0]) continue;
            if (s_nsources >= s_cap_sources) {
                u32 nc = s_cap_sources * 2;
                char (*ns)[GV3_RAG_SRC_BYTES] = (char (*)[GV3_RAG_SRC_BYTES])gv_alloc(GV3_RAG_SRC_BYTES * nc);
                if (!ns) break;
                for (u32 q = 0; q < s_nsources; q++) zcopy(ns[q], GV3_RAG_SRC_BYTES, s_sources[q]);
                gv_free(s_sources); s_sources = ns; s_cap_sources = nc;
            }
            zcopy(s_sources[s_nsources], GV3_RAG_SRC_BYTES, sl);
            s_nsources++;
        }
        gv_free(st);
    }
    u32 cn = 0;
    char *ct = gv_read(s_corp_path, RAG_CORPUS_CAP, &cn);
    if (!ct || s_nsources != ms) { if (ct) gv_free(ct); s_nsources = 0; return 0; }
    if (cn + 1 > s_corpus_alloc) {
        gv_free(s_corpus);
        s_corpus_alloc = cn + 65536;
        s_corpus = (char *)gv_alloc(s_corpus_alloc + 1);
        if (!s_corpus) { gv_free(ct); return 0; }
    }
    for (u32 q = 0; q < cn; q++) s_corpus[q] = ct[q];
    s_corpus[cn] = 0;
    s_ncorpus = cn;
    gv_free(ct);

    {
        u32 msize = 0;
        char *mt = gv_read(s_meta_path, 65536, &msize);
        if (mt) {
            char *p = mt, *l;
            gv_line(&p); gv_line(&p); gv_line(&p); gv_line(&p); gv_line(&p); gv_line(&p);
            while ((l = gv_line(&p)) != 0 && s_nchunks < mn) {
                char *tk[5]; char buf[256];
                u32 k = 0;
                while (l[k] && k < 255) { buf[k] = l[k]; k++; }
                buf[k] = 0;
                if (gv_split(buf, tk, 5, "") == 4) {
                    u64 v0 = 0, v1 = 0, v2 = 0, v3 = 0;
                    if (gv_u64(tk[0], &v0) && gv_u64(tk[1], &v1) && gv_u64(tk[2], &v2) && gv_u64(tk[3], &v3) &&
                        (u32)v0 < s_nsources && (u64)v1 + v2 <= s_ncorpus) {
                        if (s_nchunks >= s_cap_chunks) {
                            u32 nc = s_cap_chunks * 2;
                            RagChunk *ncs = (RagChunk *)gv_alloc(sizeof(RagChunk) * nc);
                            if (!ncs) break;
                            for (u32 q = 0; q < s_nchunks; q++) ncs[q] = s_chunks[q];
                            gv_free(s_chunks); s_chunks = ncs; s_cap_chunks = nc;
                        }
                        s_chunks[s_nchunks].source_id = (u32)v0;
                        s_chunks[s_nchunks].start_off = (u32)v1;
                        s_chunks[s_nchunks].text_len = (u32)v2;
                        s_chunks[s_nchunks].line_no = (u32)v3;
                        s_nchunks++;
                    }
                }
            }
            gv_free(mt);
        }
    }
    if (s_nchunks != mn) { s_nchunks = 0; return 0; }

    {
        u32 in_len = 0;
        char *raw = gv_read(s_idx_path, 48u * 1024u * 1024u, &in_len);
        int ok = 0;
        if (raw && in_len >= 32) {
            const u8 *b = (const u8 *)raw;
            if (rd_u32le(b) == 0x47524147u && rd_u32le(b + 4) == 0x49583234u && rd_u32le(b + 8) == mn && rd_u32le(b + 12) == mused) {
                u32 nv = rd_u32le(b + 12);
                u64 p = 32;
                gv_zero(s_table, sizeof(RagSlot) * RAG_VOCAB_SIZE);
                s_used_slots = 0; s_nposts = 0;
                int parse_ok = 1;
                for (u32 i = 0; i < nv; i++) {
                    if (p + 48 > in_len) { parse_ok = 0; break; }
                    char w[RAG_MAX_TERM];
                    for (u32 q = 0; q < RAG_MAX_TERM; q++) w[q] = (char)b[p++];
                    w[RAG_MAX_TERM - 1] = 0;
                    u32 df = rd_u32le(b + p); p += 4;
                    u32 cnt = rd_u32le(b + p); p += 4;
                    if (cnt > RAG_POSTS_PER_TERM || p + (u64)cnt * 8ull > in_len) { parse_ok = 0; break; }
                    u32 h = hash_word(w) & (RAG_VOCAB_SIZE - 1);
                    while (s_table[h].used && !(s_table[h].hash == hash_word(w) && gv_eq(s_table[h].word, w))) h = (h + 1) & (RAG_VOCAB_SIZE - 1);
                    s_table[h].used = 1; s_table[h].hash = hash_word(w); s_table[h].df = df;
                    zcopy(s_table[h].word, RAG_MAX_TERM, w);
                    s_table[h].head_post = 0; s_table[h].count = 0;
                    if (s_used_slots < RAG_VOCAB_SIZE) s_used_slots++;
                    /* Insert at tail so posting order matches original persistence order and count stays exact */
                    u32 prev = 0, last_idx = 0;
                    for (u32 q = 0; q < cnt; q++) {
                        u32 cid = rd_u32le(b + p), tf = rd_u32le(b + p + 4); p += 8;
                        if (cid < s_nchunks && tf) {
                            if (s_nposts >= s_cap_posts) {
                                u32 nc = s_cap_posts * 2;
                                RagPost *np = (RagPost *)gv_alloc(sizeof(RagPost) * nc);
                                if (!np) { parse_ok = 0; break; }
                                for (u32 z = 0; z < s_nposts; z++) np[z] = s_posts[z];
                                gv_free(s_posts); s_posts = np; s_cap_posts = nc;
                            }
                            u32 idx = s_nposts++;
                            s_posts[idx].chunk_id = cid;
                            s_posts[idx].tf = tf;
                            s_posts[idx].next = 0;
                            if (!prev) s_table[h].head_post = idx + 1;
                            else s_posts[last_idx].next = idx + 1;
                            prev = 1; last_idx = idx;
                            s_table[h].count++;
                        }
                    }
                    if (!parse_ok) break;
                }
                if (parse_ok && s_used_slots == mused) {
                    s_loaded_disk = 1;
                    s_nfiles = mf > s_nsources ? s_nsources : mf;
                    s_dirty = 0;
                    ok = 1;
                }
            }
        }
        if (raw) gv_free(raw);
        if (ok) return 1;
    }
    /* Rebuild index from corpus chunks (only once on load fallback, never during query) */
    for (u32 ci = 0; ci < s_nchunks; ci++) index_chunk(ci);
    s_loaded_disk = 1;
    s_nfiles = mf > s_nsources ? s_nsources : mf;
    return 1;
}

static void persona_file_path(wchar_t *out) {
    wchar_t d[MAX_PATH];
    join_w(d, MAX_PATH, s_rag_root, "rag");
    join_w(out, MAX_PATH, d, "rag_persona.txt");
}

static int save_persona_file(void) {
    wchar_t p[MAX_PATH];
    if (!s_persona_loaded || !s_persona[0]) return 0;
    persona_file_path(p);
    return gv_write(p, s_persona, slen_c(s_persona));
}

static void load_persona_file(void) {
    wchar_t p[MAX_PATH];
    u32 n = 0;
    persona_file_path(p);
    char *t = gv_read(p, 16384, &n);
    if (t && n > 10) {
        t[n] = 0;
        for (u32 i = 0; i < n; i++) if (t[i] == 0) t[i] = ' ';
        t[n] = 0;
        zcopy(s_persona, sizeof s_persona, t);
        s_persona_loaded = 1;
    }
    if (t) gv_free(t);
}


static u32 sf_rag_fetch_cb(const char *query, u32 top_k, Gv3SfEvHit *hits_out, u32 cap) {
    Gv3RagHit rh[GV3_RAG_TOP_MAX];
    u32 n;
    if (!hits_out || !cap || !s_bound) return 0;
    if (top_k > GV3_RAG_TOP_MAX) top_k = GV3_RAG_TOP_MAX;
    n = gv3_rag_query(query ? query : "", top_k, rh);
    if (n > cap) n = cap;
    for (u32 i = 0; i < n; i++) {
        u32 m = 0;
        for (; rh[i].source[m] && m + 1 < 200; m++) hits_out[i].source[m] = rh[i].source[m];
        hits_out[i].source[m] = 0;
        m = 0;
        for (; rh[i].text[m] && m + 1 < 768; m++) hits_out[i].text[m] = rh[i].text[m];
        hits_out[i].text[m] = 0;
        hits_out[i].offset = rh[i].offset;
        hits_out[i].score = rh[i].score;
    }
    return n;
}

static int sf_rag_span_verify_cb(u32 source_id, u64 offset, u32 len, const char *expected_val, u32 val_len) {
    const char *sname = gv3_sem_facts_string(source_id);
    u32 i, evl;
    (void)offset; (void)len;
    if (!s_bound || !expected_val || !val_len) return 0;
    evl = val_len;
    /* Find all chunks belonging to source sname and verify expected value appears inside the chunk text. */
    for (i = 0; i < s_nchunks; i++) {
        RagChunk *ch = &s_chunks[i];
        if (!ch->source_id || ch->source_id >= s_nsources) continue;
        if (!gv_ieq(s_sources[ch->source_id], sname)) continue;
        if (ch->start_off + ch->text_len <= s_ncorpus) {
            const char *txt = s_corpus + ch->start_off;
            u32 tl = ch->text_len, j;
            for (j = 0; j + evl <= tl; j++) {
                u32 k = 0;
                while (k < evl && ((txt[j+k]>='A'&&txt[j+k]<='Z')?txt[j+k]+32:txt[j+k]) == ((expected_val[k]>='A'&&expected_val[k]<='Z')?expected_val[k]+32:expected_val[k])) k++;
                if (k == evl) return 1;
            }
        }
    }
    return 0;
}

int gv3_rag_bind(const wchar_t *mind_root) {
    if (s_chunks) { gv_free(s_chunks); s_chunks = 0; }
    if (s_sources) { gv_free(s_sources); s_sources = 0; }
    if (s_corpus) { gv_free(s_corpus); s_corpus = 0; }
    if (s_table) { gv_free(s_table); s_table = 0; }
    if (s_posts) { gv_free(s_posts); s_posts = 0; }
    s_nchunks = s_cap_chunks = 0;
    s_nsources = s_cap_sources = 0;
    s_ncorpus = s_corpus_alloc = 0;
    s_nposts = s_cap_posts = 0;
    s_nfiles = 0;
    s_used_slots = 0;
    s_loaded_disk = 0;
    s_budget_full = 0;
    s_persona_loaded = 0;
    s_persona[0] = 0;
    s_rag_root[0] = 0;
    if (!ensure_bound(mind_root)) return 0;

    s_cap_chunks = 256;
    s_chunks = (RagChunk *)gv_alloc(sizeof(RagChunk) * s_cap_chunks);
    s_cap_sources = 128;
    s_sources = (char (*)[GV3_RAG_SRC_BYTES])gv_alloc(GV3_RAG_SRC_BYTES * s_cap_sources);
    s_corpus_alloc = 262144;
    s_corpus = (char *)gv_alloc(s_corpus_alloc + 1);
    s_table = (RagSlot *)gv_alloc(sizeof(RagSlot) * RAG_VOCAB_SIZE);
    gv_zero(s_table, sizeof(RagSlot) * RAG_VOCAB_SIZE);
    s_cap_posts = 262144;
    s_posts = (RagPost *)gv_alloc(sizeof(RagPost) * s_cap_posts);
    if (!s_chunks || !s_sources || !s_corpus || !s_table || !s_posts) return 0;
    load_all_from_disk();
    load_persona_file();
    if (gv3_sem_facts_bind(s_rag_root)) {
        gv3_sem_facts_set_rag_hooks(sf_rag_fetch_cb, sf_rag_span_verify_cb);
    }
    return 1;
}

static int persist_all(void);

int gv3_rag_add_text(const char *text, u32 bytes, const char *source) {
    u32 pos = 0, line = 1, sid;
    u32 added = 0;
    if (!text || !bytes || !source || !source[0] || !s_bound) return 0;
    if (!rag_budget_ok() && !s_defer_persist) {
        s_budget_full = 1;
        s_rejected_writes++;
        return 0;
    }
    /* Save lightweight pre-mutation markers (full rollback if budget check fails after flush attempt) */
    u32 nch0 = s_nchunks, ncor0 = s_ncorpus, nf0 = s_nfiles, ns0 = s_nsources;
    char *saved_chunks = (char *)gv_alloc(sizeof(RagChunk) * (nch0 + 1));
    RagSlot *saved_table = (RagSlot *)gv_alloc(sizeof(RagSlot) * RAG_VOCAB_SIZE);
    RagPost *saved_posts = 0;
    u32 np0 = s_nposts, nused0 = s_used_slots;
    if (saved_chunks) { gv_copy(saved_chunks, s_chunks, sizeof(RagChunk) * nch0); }
    if (saved_table) { gv_copy(saved_table, s_table, sizeof(RagSlot) * RAG_VOCAB_SIZE); }
    saved_posts = (RagPost *)gv_alloc(sizeof(RagPost) * (np0 + 1));
    if (saved_posts) gv_copy(saved_posts, s_posts, sizeof(RagPost) * np0);
    sid = source_id_for(source);
    if (sid == 0xFFFFFFFFu) return 0;

    while (pos < bytes && s_nchunks < RAG_MAX_CHUNKS) {
        u32 end = pos, target = pos + 480, last_nl = 0, l;
        while (end < bytes && end < pos + 768) {
            if (text[end] == '\n') {
                last_nl = end + 1;
                if (end + 1 >= target) break;
            }
            end++;
        }
        if (end == pos) break;
        if (last_nl > pos + 180) end = last_nl;
        while (end > pos && (text[end - 1] == '\r' || text[end - 1] == ' ' || text[end - 1] == '\t')) end--;
        if (end > pos) {
            u32 tl = end - pos;
            u32 cap_need = s_ncorpus + tl + 2;
            if (cap_need > RAG_CORPUS_CAP) { s_budget_full = 1; break; }
            if (cap_need > s_corpus_alloc) {
                u32 na = s_corpus_alloc;
                while (na < cap_need && na < RAG_CORPUS_CAP) na *= 2;
                if (na < cap_need) na = cap_need;
                char *nb = (char *)gv_alloc(na + 1);
                if (!nb) break;
                for (u32 q = 0; q < s_ncorpus; q++) nb[q] = s_corpus[q];
                gv_free(s_corpus); s_corpus = nb; s_corpus_alloc = na;
            }
            for (u32 q = 0; q < tl; q++) s_corpus[s_ncorpus + q] = text[pos + q];
            s_corpus[s_ncorpus + tl] = 0;

            /* Dedup identical adjacent chunk from same source */
            int dup = 0;
            if (s_nchunks > 0) {
                RagChunk *pc = &s_chunks[s_nchunks - 1];
                if (pc->source_id == sid && pc->text_len == tl) {
                    u32 same = 1;
                    for (u32 q = 0; q < tl; q++) if (s_corpus[pc->start_off + q] != text[pos + q]) { same = 0; break; }
                    if (same) dup = 1;
                }
            }
            if (!dup) {
                if (s_nchunks >= s_cap_chunks) {
                    u32 nc = s_cap_chunks * 2;
                    RagChunk *ncs = (RagChunk *)gv_alloc(sizeof(RagChunk) * nc);
                    if (!ncs) break;
                    for (u32 q = 0; q < s_nchunks; q++) ncs[q] = s_chunks[q];
                    gv_free(s_chunks); s_chunks = ncs; s_cap_chunks = nc;
                }
                u32 nci = s_nchunks;
                s_chunks[nci].source_id = sid;
                s_chunks[nci].start_off = s_ncorpus;
                s_chunks[nci].text_len = tl;
                s_chunks[nci].line_no = line;
                s_nchunks++;
                s_ncorpus += tl;
                s_corpus[s_ncorpus] = 0;
                index_chunk(nci);
                added++;
            }
            for (l = pos; l < end; l++) if (text[l] == '\n') line++;
            pos = end;
            while (pos < bytes && (text[pos] == '\r' || text[pos] == '\n')) {
                if (text[pos] == '\n') line++;
                pos++;
            }
            if (end < bytes && last_nl <= pos && pos > 64) {
                u32 back = pos - 64;
                while (back > 0 && text[back] != ' ' && text[back] != '\n') back--;
                if (text[back] == '\n') { back++; line--; }
                pos = back;
            }
        } else {
            pos = end + 1;
        }
    }
    s_nfiles++;
    int pok = s_defer_persist ? 1 : persist_all();
    if (!pok) {
        /* Budget rejected or persistence failed: restore exact prior in-memory state; disk files are untouched. */
        s_nchunks = nch0; s_ncorpus = ncor0; s_nfiles = nf0; s_nsources = ns0;
        s_used_slots = nused0; s_nposts = np0;
        s_corpus[s_ncorpus] = 0;
        if (saved_chunks) gv_copy(s_chunks, saved_chunks, sizeof(RagChunk) * nch0);
        if (saved_table) gv_copy(s_table, saved_table, sizeof(RagSlot) * RAG_VOCAB_SIZE);
        if (saved_posts) gv_copy(s_posts, saved_posts, sizeof(RagPost) * np0);
        s_rejected_writes++;
        if (saved_chunks) gv_free(saved_chunks);
        if (saved_table) gv_free(saved_table);
        if (saved_posts) gv_free(saved_posts);
        return 0;
    }
    s_loaded_disk = 1;
    if (saved_chunks) gv_free(saved_chunks);
    if (saved_table) gv_free(saved_table);
    if (saved_posts) gv_free(saved_posts);
    if (added && s_bound && s_rag_root[0]) {
        if (gv3_sem_facts_bind(s_rag_root)) {
            gv3_sem_facts_set_rag_hooks(sf_rag_fetch_cb, sf_rag_span_verify_cb);
            gv3_sem_facts_ingest(text, bytes, source, 0);
        }
    }
    return added != 0 || s_nchunks > 0;
}

int gv3_rag_add_file(const char *path, u32 max_bytes) {
    wchar_t *w;
    u32 n = 0;
    char *raw;
    int ok = 0;
    if (!path || !path[0] || !s_bound) return 0;
    w = gv_wide(path);
    if (!w) return 0;
    if (max_bytes < 4096 || max_bytes > (16u * 1024u * 1024u)) max_bytes = (1u << 20);
    raw = gv_read(w, max_bytes, &n);
    gv_free(w);
    if (!raw || !n) { if (raw) gv_free(raw); return 0; }
    if (n >= 2 && (u8)raw[0] == 0xFFu && (u8)raw[1] == 0xFEu) {
        char *u8s = (char *)gv_alloc((u64)n * 2 + 4);
        if (u8s) {
            u32 o = 0;
            for (u32 i = 2; i + 1 < n && o + 1 < n * 2; i += 2) {
                u32 cp = (u8)raw[i] | ((u32)(u8)raw[i + 1] << 8);
                if (cp < 0x80) u8s[o++] = (char)cp;
                else if (cp < 0x800) { u8s[o++] = (char)(0xC0 | (cp >> 6)); u8s[o++] = (char)(0x80 | (cp & 63)); }
                else { u8s[o++] = (char)(0xE0 | (cp >> 12)); u8s[o++] = (char)(0x80 | ((cp >> 6) & 63)); u8s[o++] = (char)(0x80 | (cp & 63)); }
            }
            u8s[o] = 0;
            ok = gv3_rag_add_text(u8s, o, path);
            gv_free(u8s);
        }
    } else {
        u32 o = 0;
        for (u32 i = 0; i < n; i++) if (raw[i] != 0) raw[o++] = raw[i];
        raw[o] = 0;
        ok = gv3_rag_add_text(raw, o, path);
    }
    gv_free(raw);
    return ok;
}

void gv3_rag_set_defer_persist(int on) {
    s_defer_persist = on ? 1 : 0;
}

int gv3_rag_flush(void) {
    s_defer_persist = 0;
    return persist_all();
}

int gv3_rag_capture_persona(const char *persona_text, const char *provenance_label) {
    if (!persona_text || !persona_text[0]) return 0;
    if (!s_persona_loaded) {
        zcopy(s_persona, sizeof s_persona, persona_text);
        s_persona_loaded = 1;
        save_persona_file();
    }
    if (provenance_label && provenance_label[0]) {
        char *pb = (char *)gv_alloc(16384);
        if (pb) {
            pb[0] = 0;
            zcat(pb, 16384, "BigDaddyG persona and system prompt (provenance ");
            zcat(pb, 16384, provenance_label);
            zcat(pb, 16384, "):\n");
            zcatn(pb, 16384, persona_text, slen_c(persona_text) > 10000 ? 10000 : slen_c(persona_text));
            zcat(pb, 16384, "\nCore traits: answer directly and concisely, no unnecessary preamble or fluff, get to the point immediately, lead with the direct answer, support with brief explanation, prioritize clarity and speed.\n");
            gv3_rag_add_text(pb, slen_c(pb), provenance_label);
            gv_free(pb);
        }
    }
    return 1;
}

void gv3_rag_stats(u32 *chunks, u32 *files, u64 *bytes, int *loaded_from_disk) {
    if (chunks) *chunks = s_nchunks;
    if (files) *files = s_nsources;
    if (bytes) *bytes = rag_disk_bytes();
    if (loaded_from_disk) *loaded_from_disk = s_loaded_disk;
}

u32 gv3_rag_query(const char *query, u32 top_k, Gv3RagHit *hits) {
    char qterms[32][RAG_MAX_TERM];
    u32 nt = 0;
    u32 best_score[GV3_RAG_TOP_MAX], best_id[GV3_RAG_TOP_MAX], best_mt[GV3_RAG_TOP_MAX];
    u32 nb = 0;

    if (!query || !hits || !top_k || !s_nchunks || !s_table) return 0;
    if (top_k > GV3_RAG_TOP_MAX) top_k = GV3_RAG_TOP_MAX;
    for (u32 i = 0; i < top_k; i++) { best_score[i] = 0; best_id[i] = 0; best_mt[i] = 0; }

    /* Tokenize query preserving order for phrase bonus */
    {
        char qw[64][RAG_MAX_TERM];
        u32 nqw = extract_terms(query, slen_c(query), qw, 64, 0);
        for (u32 i = 0; i < nqw && nt < 32; i++) {
            if (is_stopword(qw[i]) && nqw > 1) continue;
            int dup = 0;
            for (u32 t = 0; t < nt; t++) if (gv_eq(qterms[t], qw[i])) dup = 1;
            if (!dup) zcopy(qterms[nt++], RAG_MAX_TERM, qw[i]);
        }
    }
    if (!nt) return 0;

    /* Accumulate scores per chunk into a small map (max 512 candidates) using direct arrays */
    {
        u32 cand_n = s_nchunks;
        u32 *c_score = (u32 *)gv_alloc(sizeof(u32) * (cand_n ? cand_n : 1u));
        u32 *c_mt = (u32 *)gv_alloc(sizeof(u32) * (cand_n ? cand_n : 1u));
        if (!c_score || !c_mt) { if (c_score) gv_free(c_score); if (c_mt) gv_free(c_mt); return 0; }
        for (u32 i = 0; i < cand_n; i++) { c_score[i] = 0; c_mt[i] = 0; }

        for (u32 t = 0; t < nt; t++) {
            u32 h = hash_word(qterms[t]) & (RAG_VOCAB_SIZE - 1);
            u32 qhops = 0;
            while (s_table[h].used && qhops < RAG_VOCAB_SIZE) {
                if (s_table[h].hash == hash_word(qterms[t]) && gv_eq(s_table[h].word, qterms[t])) break;
                h = (h + 1) & (RAG_VOCAB_SIZE - 1);
                qhops++;
            }
            if (qhops >= RAG_VOCAB_SIZE) continue;
            if (!s_table[h].used) continue;
            RagSlot *s = &s_table[h];
            /* IDF-weighted score: rare terms weigh much more than common terms */
            u32 wgt;
            {
                u32 df = s->df;
                u32 idf_mult = 4000u / (df + 8u); /* 4000/(8+8)=250 for ultra rare; 4000/(1000+8)=4 for common */
                wgt = (120 + slen_c(qterms[t]) * 25) * (idf_mult + 12) / 8;
                if (wgt > 80000u) wgt = 80000u;
                if (wgt < 40u) wgt = 40u;
            }
            u32 count = 0;
            for (u32 pi = s->head_post; pi; pi = s_posts[pi - 1].next) {
                u32 ci = s_posts[pi - 1].chunk_id, tf = s_posts[pi - 1].tf;
                if (ci >= s_nchunks) continue;
                u32 sc = wgt * (tf > 4 ? 4 : tf);
                c_score[ci] += sc;
                c_mt[ci] |= (1u << (t < 31 ? t : 30));
                if (++count > 2048) break;
            }
        }
        for (u32 ci = 0; ci < s_nchunks; ci++) {
            if (!c_score[ci]) continue;
            u32 score = c_score[ci];
            u32 mt = 0;
            for (u32 q = 0; q < 32; q++) if ((c_mt[ci] >> q) & 1u) mt++;
            if (nt >= 3 && mt < 2) continue;
            if (nt == 2 && mt < 1) continue;
            /* Phrase proximity bonus using chunk text? NO TEXT RESCAN RULE: RAG queries must not rescan chunk text!
               Phrase bonus via adjacency is skipped to strictly guarantee RAG_CONTEXT_RESCAN=0. */
            if (s_chunks[ci].text_len > 400) score = (score * 95) / 100;

            if (nb < top_k || score > best_score[nb - 1]) {
                u32 pos = (nb < top_k) ? nb++ : (top_k - 1);
                while (pos > 0 && best_score[pos - 1] < score) {
                    best_score[pos] = best_score[pos - 1];
                    best_id[pos] = best_id[pos - 1];
                    best_mt[pos] = best_mt[pos - 1];
                    pos--;
                }
                best_score[pos] = score;
                best_id[pos] = ci;
                best_mt[pos] = mt;
            }
        }
        for (u32 i = 0; i < nb; i++) {
            RagChunk *ch = &s_chunks[best_id[i]];
            Gv3RagHit *h = &hits[i];
            h->id = best_id[i];
            h->score = best_score[i];
            h->matched_terms = best_mt[i];
            h->offset = ch->start_off;
            zcopy(h->source, GV3_RAG_SRC_BYTES, s_sources[ch->source_id]);
            u32 cl = ch->text_len < GV3_RAG_CHUNK_BYTES - 1 ? ch->text_len : GV3_RAG_CHUNK_BYTES - 1;
            for (u32 z = 0; z < cl; z++) h->text[z] = s_corpus[ch->start_off + z];
            h->text[cl] = 0;
        }
        gv_free(c_score); gv_free(c_mt);
        return nb;
    }
}

static u32 match_content_terms(const char *span, char words[][RAG_MAX_TERM], u32 nqw) {
    u32 hits = 0;
    for (u32 i = 0; i < nqw; i++) {
        if (slen_c(words[i]) >= 3 && contains_ci(span, words[i])) hits++;
    }
    return hits;
}

/* Require exact numeric literal boundary match (preserve 3.125 != 3.1250? exact string token with non-digit boundaries). */
static int span_has_exact_number(const char *span, const char *numstr) {
    u32 nl = slen_c(numstr);
    if (!nl) return 1;
    for (u32 i = 0; span[i]; i++) {
        if (span[i] < '0' || span[i] > '9') continue;
        if (i > 0 && span[i - 1] == '.') continue;
        u32 k = 0;
        while (k < nl && span[i + k] == numstr[k]) k++;
        if (k != nl) continue;
        char after = span[i + k];
        /* Reject substring match of a longer number (e.g. 83 in 830 or 83.5) */
        if ((after >= '0' && after <= '9') || after == '.') continue;
        return 1;
    }
    return 0;
}

/* Returns 1 iff span is independently relevant enough to answer `question`.
   Sets *cover_out to fraction of question content terms matched (0..100). */
static int span_relevance_score(const char *span, const char *question, char words[][RAG_MAX_TERM], u32 nqw, char nums[][32], u32 nnum, u32 *cover_out) {
    if (!span || !span[0]) return 0;
    u32 matched = match_content_terms(span, words, nqw);
    u32 num_hit = 0;
    for (u32 n = 0; n < nnum; n++) if (span_has_exact_number(span, nums[n])) num_hit++;
    u32 total_terms = nqw;
    u32 total_need = total_terms + (nnum ? 1 : 0);
    if (nnum > 0) num_hit = num_hit ? 1 : 0; else num_hit = 0;

    u32 cover_pct = 0;
    if (total_terms > 0) cover_pct = (matched * 100u) / total_terms;
    else if (nnum > 0) cover_pct = num_hit ? 100u : 0u;
    if (cover_out) *cover_out = cover_pct;

    /* Content-word coverage must be meaningful:
       - For specific content questions with >=2 distinct content terms, require >=50% coverage AND >=2 matched (or 1 if total_terms==1 or high coverage).
       - Single content-word questions require that content word OR number to match. */
    int ok = 0;
    if (total_terms >= 3) ok = (matched * 100u >= total_terms * 45u) && matched >= 2;
    else if (total_terms == 2) ok = (matched >= 1) || (num_hit > 0);
    else if (total_terms == 1) ok = (matched >= 1) || (num_hit > 0 && contains_ci(question, "how") == 0 && 0);
    else ok = (num_hit > 0);

    /* Unrelated parameter/settings lines must never be attached to a domain question unless question asks about them. */
    {
        /* Only reject a span as parameter-only if it has NO non-PARAMETER domain sentences. */
        int has_non_param_sentence = 0;
        u32 si = 0, ss = 0, slen_s = slen_c(span);
        while (si <= slen_s) {
            if (si == slen_s || span[si] == '\n' || span[si] == '.') {
                if (si - ss >= 6) {
                    char tmp_line[768]; u32 ln = (si - ss) < 767 ? (si - ss) : 767;
                    for (u32 q = 0; q < ln; q++) tmp_line[q] = span[ss + q];
                    tmp_line[ln] = 0;
                    if (!contains_ci(tmp_line, "PARAMETER ")) has_non_param_sentence = 1;
                }
                ss = si + 1;
            }
            si++;
        }
        int is_param_line = (!has_non_param_sentence) && contains_ci(span, "PARAMETER ") &&
                            (contains_ci(span, "temperature ") || contains_ci(span, "top_p") || contains_ci(span, "num_predict"));
        if (is_param_line && !contains_ci(question, "param") && !contains_ci(question, "top_p") && !contains_ci(question, "num_predict") && !contains_ci(question, "sampling")) {
            ok = 0;
        }
    }

    u32 score = matched * 20u + num_hit * 15u;
    if (nnum > 0 && !num_hit && (contains_ci(question, "how many") || contains_ci(question, "how much") || contains_ci(question, "temperature") || contains_ci(question, "hours"))) {
        /* Numeric question: strongly penalize spans lacking numeric values when others have them */
        int has_any_num = 0;
        for (u32 z = 0; span[z]; z++) if (span[z] >= '0' && span[z] <= '9') has_any_num = 1;
        if (!has_any_num) score = score > 20u ? score - 20u : 0u;
    }
    return ok ? (int)(score + 1u) : 0;
}

static int extract_relevant_span(const char *chunk, const char *question, char *out, u32 cap) {
    char qw[24][RAG_MAX_TERM];
    u32 nqw = extract_terms(question, slen_c(question), qw, 24, 1);
    char nums[8][32];
    u32 nnum_all = 0;
    const char *qp = question;
    while (*qp && nnum_all < 8) {
        if (*qp >= '0' && *qp <= '9') {
            u32 k = 0;
            while (*qp && ((*qp >= '0' && *qp <= '9') || *qp == '.') && k + 1 < 32) nums[nnum_all][k++] = *qp++;
            nums[nnum_all][k] = 0;
            if (k) nnum_all++;
            while (*qp && *qp != ' ' && *qp != '\n') qp++;
        } else qp++;
    }

    char best[GV3_RAG_CHUNK_BYTES];
    best[0] = 0;
    u32 best_rank = 0;
    const char *p = chunk;

    while (*p) {
        char sent[GV3_RAG_CHUNK_BYTES];
        u32 sl = 0;
        /* Preserve decimal points inside numbers: only break sentence on '.' not surrounded by digits! */
        while (*p && *p != '\n' && *p != '!' && *p != '?') {
            if (*p == '.') {
                int prev_digit = (p > chunk && p[-1] >= '0' && p[-1] <= '9');
                int next_digit = (p[1] >= '0' && p[1] <= '9');
                if (!(prev_digit && next_digit)) break;
            }
            if (sl + 1 < sizeof sent) sent[sl++] = *p;
            p++;
        }
        if (*p) p++;
        while (sl > 0 && (sent[sl-1] == ' ' || sent[sl-1] == '\t' || sent[sl-1] == '\r')) sl--;
        sent[sl] = 0;
        if (sl < 6) continue;

        u32 cov = 0;
        int sc = span_relevance_score(sent, question, qw, nqw, nums, nnum_all, &cov);
        if (sc <= 0) continue;

        /* Sentence with digits gets a bonus for numeric/how-many/temperature/hours questions */
        int has_num = 0;
        for (u32 z = 0; z < sl; z++) if (sent[z] >= '0' && sent[z] <= '9') has_num = 1;
        u32 rank = (u32)sc + cov;
        if (has_num && (contains_ci(question, "how many") || contains_ci(question, "how much") || contains_ci(question, "hours") || contains_ci(question, "temperature") || contains_ci(question, "number"))) rank += 25u;
        if (contains_ci(question, "who") && contains_ci(sent, "are")) rank += 8u;
        if ((contains_ci(question, "system") || contains_ci(question, "persona") || contains_ci(question, "prompt")) &&
            (contains_ci(sent, "you are") || contains_ci(sent, "system") || contains_ci(sent, "bigdaddyg"))) rank += 20u;

        if (rank > best_rank) { best_rank = rank; zcopy(best, sizeof best, sent); }
    }
    if (best[0]) { zcopy(out, cap, best); return 1; }
    out[0] = 0;
    return 0;
}

int gv3_rag_answer(const char *question, char *answer, u32 acap, Gv3RagHit *hits, u32 *hits_out, u32 *top_score_out) {
    Gv3RagHit local_hits[GV3_RAG_TOP_MAX];
    Gv3RagHit *use_h = hits ? hits : local_hits;
    u32 req_h = (hits_out && *hits_out > 0 && *hits_out <= GV3_RAG_TOP_MAX) ? *hits_out : 0;
    u32 want_h = req_h ? req_h : 5;
    u32 nh, top_score;
    if (!question || !answer || acap < 64) return 0;
    answer[0] = 0;
    if (hits_out) *hits_out = 0; /* zeroed AFTER reading requested count */
    if (top_score_out) *top_score_out = 0;

    {
        char sf_why[128];
        int sf = gv3_sem_facts_try_qa(question, answer, acap, sf_why, sizeof sf_why);
        if (sf == 1 && answer[0]) return 1;
        if (sf == -1) return 0;
    }
    nh = gv3_rag_query(question, want_h, use_h);
    top_score = nh ? use_h[0].score : 0;
    if (top_score_out) *top_score_out = top_score;
    if (!nh || top_score < 300) return 0;

    char qw[24][RAG_MAX_TERM], nums[8][32];
    u32 nqw = extract_terms(question, slen_c(question), qw, 24, 1), nnum = 0;
    const char *qp = question;
    while (*qp && nnum < 8) {
        if (*qp >= '0' && *qp <= '9') {
            u32 k = 0;
            while (*qp && ((*qp >= '0' && *qp <= '9') || *qp == '.') && k + 1 < 32) nums[nnum][k++] = *qp++;
            nums[nnum][k] = 0;
            if (k) nnum++;
            while (*qp && *qp != ' ' && *qp != '\n') qp++;
        } else qp++;
    }

    /* Top hit must pass strict content coverage (not merely a single matching term when question is specific). */
    u32 top_matched = match_content_terms(use_h[0].text, qw, nqw);
    int top_specific_ok = 1;
    if (nqw >= 3) top_specific_ok = (top_matched * 100u >= nqw * 40u) && top_matched >= 2;
    else if (nqw >= 1) top_specific_ok = (top_matched >= 1);
    if (!top_specific_ok) return 0;

    /* Compose answer ONLY from spans that individually pass relevance validation. */
    char parts[3][420];
    u32 used = 0;
    for (u32 i = 0; i < nh && used < (req_h ? (req_h < 3u ? req_h : 3u) : 3u); i++) {
        char sp[420];
        u32 cov = 0;
        int sc = span_relevance_score(use_h[i].text, question, qw, nqw, nums, nnum, &cov);
        if (sc <= 0) continue;
        if (!extract_relevant_span(use_h[i].text, question, sp, sizeof sp)) continue;
        /* Final sentence-level check */
        int sc2 = span_relevance_score(sp, question, qw, nqw, nums, nnum, &cov);
        if (sc2 <= 0) continue;
        int dup = 0;
        for (u32 k = 0; k < used; k++) if (gv_eq(parts[k], sp)) dup = 1;
        if (!dup) { zcopy(parts[used], 420, sp); used++; }
    }
    if (!used) return 0;
    if (hits_out) *hits_out = nh;

    char tmp[1600];
    tmp[0] = 0;
    for (u32 i = 0; i < used; i++) {
        if (i) zcat(tmp, sizeof tmp, " ");
        zcat(tmp, sizeof tmp, parts[i]);
        u32 pl = slen_c(parts[i]);
        if (pl && parts[i][pl - 1] != '.') zcat(tmp, sizeof tmp, ".");
    }
    u32 n = slen_c(tmp);
    if (n >= acap) {
        n = acap - 4;
        while (n > 20 && tmp[n] != ' ') n--;
        tmp[n] = 0;
        zcat(tmp, sizeof tmp, "...");
    }
    zcopy(answer, acap, tmp);
    return 1;
}

int gv3_rag_try_answer(const wchar_t *mind_root, const char *question, char *answer, u32 acap) {
    u32 top_score = 0, hits = 0;
    Gv3RagHit h[5];
    if (!question || !answer || acap < 32) return 0;
    if (mind_root && (!s_bound || mind_root[0] != s_rag_root[0])) {
        if (!gv3_rag_bind(mind_root)) return 0;
    }
    {
        u32 hn = 5;
        if (!gv3_rag_answer(question, answer, acap, h, &hn, &top_score)) return 0;
        hits = hn;
    }
    return (top_score >= 350 && hits > 0) ? 1 : 0;
}

int gv3_bigdaddy_persona(char *out, u32 cap) {
    if (s_persona_loaded && s_persona[0]) {
        if (out && cap) zcopy(out, cap, s_persona);
        return 1;
    }
    return 0;
}

void gv3_bigdaddy_style(const char *raw_answer, char *out, u32 cap) {
    if (!raw_answer) { if (out && cap) out[0] = 0; return; }
    zcopy(out, cap, raw_answer);
}

/* ================= Ollama store digestion & GGUF metadata ================= */

static void wide_to_utf8_simple(const wchar_t *w, char *out, u32 cap) {
    u32 i = 0, o = 0;
    while (w && w[i] && o + 1 < cap) {
        u32 c = w[i++];
        if (c < 0x80) out[o++] = (char)c;
        else if (c < 0x800) { out[o++] = (char)(0xC0 | (c >> 6)); out[o++] = (char)(0x80 | (c & 63)); }
        else { out[o++] = (char)(0xE0 | (c >> 12)); out[o++] = (char)(0x80 | ((c >> 6) & 63)); out[o++] = (char)(0x80 | (c & 63)); }
    }
    out[o] = 0;
}

static int rh_exact(HANDLE h, void *p, DWORD n) {
    DWORD got = 0;
    return ReadFile(h, p, n, &got, 0) && got == n;
}
static int rh_skip(HANDLE h, u64 n) {
    LARGE_INTEGER d;
    d.QuadPart = (LONGLONG)n;
    return SetFilePointerEx(h, d, 0, FILE_CURRENT) != 0;
}
static int g_read_str(HANDLE h, char *out, u32 cap) {
    u64 n = 0;
    char tmp[256];
    u32 copied = 0;
    if (!rh_exact(h, &n, 8) || n > 32ull * 1024ull * 1024ull) return 0;
    if (out && cap) out[0] = 0;
    while (n) {
        DWORD chunk = n > sizeof tmp ? (DWORD)sizeof tmp : (DWORD)n;
        if (!rh_exact(h, tmp, chunk)) return 0;
        if (out && cap && copied + 1 < cap) {
            for (DWORD i = 0; i < chunk && copied + 1 < cap; i++) out[copied++] = tmp[i];
            out[copied] = 0;
        }
        n -= chunk;
    }
    return 1;
}
/* Inventory skip: consume the GGUF length prefix, then seek the payload. */
static int g_skip_str(HANDLE h) {
    u64 n = 0;
    if (!rh_exact(h, &n, 8) || n > 32ull * 1024ull * 1024ull) return 0;
    return n == 0 ? 1 : rh_skip(h, n);
}
static u32 rcad_fnv_update(u32 h, const void *p, u32 n) {
    const u8 *b = (const u8 *)p;
    for (u32 i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h ? h : 1u;
}
/* Hash a tokenizer string payload while streaming; do not retain the string. */
static int g_hash_skip_str(HANDLE h, u32 *hp) {
    u64 n = 0;
    u8 tmp[512];
    if (!rh_exact(h, &n, 8) || n > 32ull * 1024ull * 1024ull) return 0;
    *hp = rcad_fnv_update(*hp, &n, 8);
    while (n) {
        DWORD chunk = n > sizeof tmp ? (DWORD)sizeof tmp : (DWORD)n;
        if (!rh_exact(h, tmp, chunk)) return 0;
        *hp = rcad_fnv_update(*hp, tmp, chunk);
        n -= chunk;
    }
    return 1;
}
static int g_skip_scalar(HANDLE h, u32 t);
static int g_read_uint(HANDLE h, u32 t, u64 *out) {
    u64 v = 0; u32 v32 = 0; unsigned short v16 = 0; u8 v8 = 0;
    *out = 0;
    switch (t) {
    case 0: case 7: if (!rh_exact(h, &v8, 1)) return 0; *out = v8; return 1;
    case 1: { char c; if (!rh_exact(h, &c, 1)) return 0; *out = (u64)(i64)c; return 1; }
    case 2: case 3: if (!rh_exact(h, &v16, 2)) return 0; *out = (u64)v16; return 1;
    case 4: if (!rh_exact(h, &v32, 4)) return 0; *out = (u64)v32; return 1;
    case 5: { int x; if (!rh_exact(h, &x, 4)) return 0; *out = (u64)(i64)x; return 1; }
    case 10: case 11: if (!rh_exact(h, &v, 8)) return 0; *out = v; return 1;
    default: return 0;
    }
}
static int g_skip_scalar(HANDLE h, u32 t) {
    switch (t) {
    case 0: case 1: case 7: return rh_skip(h, 1);
    case 2: case 3: return rh_skip(h, 2);
    case 4: case 5: case 6: return rh_skip(h, 4);
    case 10: case 11: case 12: return rh_skip(h, 8);
    case 8: return g_skip_str(h);
    case 9: {
        u32 et = 0; u64 n = 0;
        if (!rh_exact(h, &et, 4) || !rh_exact(h, &n, 8) || n > 100000000ull) return 0;
        if (et == 8) {
            for (u64 i = 0; i < n; i++) if (!g_skip_str(h)) return 0;
            return 1;
        }
        if (et != 9) {
            u32 width = 0;
            if (et == 0 || et == 1 || et == 7) width = 1;
            else if (et == 2 || et == 3) width = 2;
            else if (et == 4 || et == 5 || et == 6) width = 4;
            else if (et == 10 || et == 11 || et == 12) width = 8;
            if (width) return rh_skip(h, n * (u64)width);
        }
        for (u64 i = 0; i < n; i++) if (!g_skip_scalar(h, et)) return 0;
        return 1;
    }
    default: return 0;
    }
}

static u32 rcad_type_width(u32 et) {
    if (et == 0 || et == 1 || et == 7) return 1;
    if (et == 2 || et == 3) return 2;
    if (et == 4 || et == 5 || et == 6) return 4;
    if (et == 10 || et == 11 || et == 12) return 8;
    return 0;
}

static int g_hash_skip_array(HANDLE h, u32 et, u64 n, u32 *hp) {
    u8 tmp[512];
    *hp = rcad_fnv_update(*hp, &et, 4);
    *hp = rcad_fnv_update(*hp, &n, 8);
    if (et == 8) {
        for (u64 i = 0; i < n; i++) if (!g_hash_skip_str(h, hp)) return 0;
        return 1;
    }
    {
        u32 width = rcad_type_width(et);
        u64 bytes;
        if (!width) return 0;
        bytes = n * (u64)width;
        while (bytes) {
            DWORD chunk = bytes > sizeof tmp ? (DWORD)sizeof tmp : (DWORD)bytes;
            if (!rh_exact(h, tmp, chunk)) return 0;
            *hp = rcad_fnv_update(*hp, tmp, chunk);
            bytes -= chunk;
        }
    }
    return 1;
}

/* Cache parsed GGUF blobs by hash so duplicate manifests sharing weights parse once. */
static char s_parsed_gguf_hashes[256][72];
static char s_parsed_gguf_sums[256][1024];
static char *s_parsed_gguf_full[256];
static u32 s_nparsed_gguf = 0;
static char s_tok_fp[128][24];
static u32 s_ntok_fp = 0;
static u32 s_unique_gguf = 0;
static u32 s_tok_reuse = 0;
static u32 s_ckpt_hits = 0;
static u32 s_vocab_scans = 0;

static int extract_gguf_summary(const wchar_t *blob_path, const char *hex_key, char *out, u32 cap, char *meta_first_line, u32 fl_cap) {
    /* Check cache first */
    for (u32 c = 0; c < s_nparsed_gguf; c++) {
        if (gv_eq(s_parsed_gguf_hashes[c], hex_key)) {
            zcopy(meta_first_line, fl_cap, s_parsed_gguf_sums[c]);
            if (out && cap) {
                if (s_parsed_gguf_full[c]) zcopy(out, cap, s_parsed_gguf_full[c]);
                else { zcopy(out, cap, meta_first_line); zcat(out, cap, "\n"); }
            }
            s_ckpt_hits++;
            return 1;
        }
    }

    HANDLE h = CreateFileW(blob_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    u32 ver = 0, kv_i;
    u64 nt = 0, nk = 0;
    char arch[64] = "", name[96] = "", tok_model[32] = "";
    char *chat_tmpl = (char *)gv_alloc(32768);
    u64 block_count = 0, ctx_len = 0, emb_len = 0, heads = 0, kv_heads = 0, ftype = 0, bos = 0, eos = 0, vocab = 0;
    int has_bos = 0, has_eos = 0;
    char special_tokens[512];
    u32 tok_hash = 2166136261u;
    if (chat_tmpl) chat_tmpl[0] = 0;
    special_tokens[0] = 0;

    if (h == INVALID_HANDLE_VALUE) { if (chat_tmpl) gv_free(chat_tmpl); return 0; }
    char magic[4];
    if (!rh_exact(h, magic, 4) || magic[0] != 'G' || magic[1] != 'G' || magic[2] != 'U' || magic[3] != 'F' ||
        !rh_exact(h, &ver, 4) || !rh_exact(h, &nt, 8) || !rh_exact(h, &nk, 8) ||
        nk > 100000 || nt > 1000000) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }

    for (kv_i = 0; kv_i < (u32)nk; kv_i++) {
        char key[128];
        u32 type = 0;
        if (!g_read_str(h, key, sizeof key) || !rh_exact(h, &type, 4)) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }
        if (type == 8) {
            if (gv_eq(key, "tokenizer.chat_template")) {
                /* Read full chat_template (bounded 32 KB) */
                u64 n = 0; char tmp[256]; u32 copied = 0;
                if (!rh_exact(h, &n, 8) || n > 32768 || !chat_tmpl) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }
                while (n) {
                    DWORD ch = n > sizeof tmp ? (DWORD)sizeof tmp : (DWORD)n;
                    if (!rh_exact(h, tmp, ch)) { CloseHandle(h); gv_free(chat_tmpl); return 0; }
                    for (DWORD i = 0; i < ch && copied + 1 < 32768; i++) chat_tmpl[copied++] = tmp[i];
                    n -= ch;
                }
                chat_tmpl[copied] = 0;
            } else {
                char val[256];
                if (!g_read_str(h, val, sizeof val)) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }
                if (gv_eq(key, "general.architecture")) zcopy(arch, sizeof arch, val);
                else if (gv_eq(key, "general.name")) zcopy(name, sizeof name, val);
                else if (gv_eq(key, "tokenizer.ggml.model")) zcopy(tok_model, sizeof tok_model, val);
            }
        } else if (type == 9) {
            u32 et = 0; u64 n = 0;
            if (!rh_exact(h, &et, 4) || !rh_exact(h, &n, 8) || n > 100000000ull) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }
            if (gv_eq(key, "tokenizer.ggml.tokens") && et == 8) {
                vocab = n;
                /* Skip vocabulary payloads; identity uses merges/scores/types/config. */
                for (u64 i = 0; i < n; i++) if (!g_skip_str(h)) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }
            } else if (gv_starts(key, "tokenizer.ggml.")) {
                if (!g_hash_skip_array(h, et, n, &tok_hash)) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }
            } else if (et == 8) {
                for (u64 i = 0; i < n; i++) if (!g_skip_str(h)) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }
            } else {
                for (u64 i = 0; i < n; i++) if (!g_skip_scalar(h, et)) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }
            }
        } else {
            u64 v = 0;
            if (g_read_uint(h, type, &v)) {
                if (contains_ci(key, ".block_count") && !block_count) block_count = v;
                if (contains_ci(key, ".context_length") && !ctx_len) ctx_len = v;
                if (contains_ci(key, ".embedding_length") && !emb_len) emb_len = v;
                if (contains_ci(key, ".attention.head_count_kv")) kv_heads = v;
                else if (contains_ci(key, ".attention.head_count")) heads = v;
                if (gv_eq(key, "general.file_type")) ftype = v;
                if (gv_eq(key, "tokenizer.ggml.bos_token_id")) { bos = v; has_bos = 1; }
                if (gv_eq(key, "tokenizer.ggml.eos_token_id")) { eos = v; has_eos = 1; }
            } else if (!g_skip_scalar(h, type)) { CloseHandle(h); if (chat_tmpl) gv_free(chat_tmpl); return 0; }
        }
    }
    CloseHandle(h);

    meta_first_line[0] = 0;
    zcat(meta_first_line, fl_cap, "architecture="); zcat(meta_first_line, fl_cap, arch);
    zcat(meta_first_line, fl_cap, " name="); zcat(meta_first_line, fl_cap, name);
    zcat(meta_first_line, fl_cap, " layers="); putu(meta_first_line, fl_cap, block_count);
    zcat(meta_first_line, fl_cap, " ctx="); putu(meta_first_line, fl_cap, ctx_len);
    zcat(meta_first_line, fl_cap, " emb="); putu(meta_first_line, fl_cap, emb_len);
    zcat(meta_first_line, fl_cap, " file_type="); putu(meta_first_line, fl_cap, ftype);
    zcat(meta_first_line, fl_cap, " tok="); putu(meta_first_line, fl_cap, vocab);

    if (out && cap) {
        out[0] = 0;
        zcat(out, cap, meta_first_line);
        zcat(out, cap, " heads="); putu(out, cap, heads);
        zcat(out, cap, " kv_heads="); putu(out, cap, kv_heads);
        zcat(out, cap, " tokenizer_model="); zcat(out, cap, tok_model);
        if (has_bos) { zcat(out, cap, " bos="); putu(out, cap, bos); }
        if (has_eos) { zcat(out, cap, " eos="); putu(out, cap, eos); }
        zcat(out, cap, " tokenizer_fp="); putu(out, cap, tok_hash);
        zcat(out, cap, "\nGGUF tokenizer.chat_template (Jinja):\n");
        if (chat_tmpl) zcat(out, cap, chat_tmpl);
        zcat(out, cap, "\n");
        {
            char fp[24];
            u32 fi = 0, hv;
            tok_hash = rcad_fnv_update(tok_hash, tok_model, slen_c(tok_model));
            tok_hash = rcad_fnv_update(tok_hash, &vocab, 8);
            tok_hash = rcad_fnv_update(tok_hash, &bos, 8);
            tok_hash = rcad_fnv_update(tok_hash, &eos, 8);
            hv = tok_hash;
            fp[fi++] = 't';
            for (int sh = 28; sh >= 0; sh -= 4) {
                u32 nyb = (hv >> sh) & 15u;
                fp[fi++] = (char)(nyb < 10 ? '0' + nyb : 'a' + (nyb - 10));
            }
            fp[fi] = 0;
            int seen = 0;
            for (u32 t = 0; t < s_ntok_fp; t++) if (gv_eq(s_tok_fp[t], fp)) seen = 1;
            if (seen) s_tok_reuse++;
            else if (s_ntok_fp < 128) zcopy(s_tok_fp[s_ntok_fp++], 24, fp);
        }
        if (s_nparsed_gguf < 256) {
            u32 nout = slen_c(out);
            zcopy(s_parsed_gguf_hashes[s_nparsed_gguf], 72, hex_key);
            zcopy(s_parsed_gguf_sums[s_nparsed_gguf], 1024, meta_first_line);
            s_parsed_gguf_full[s_nparsed_gguf] = (char *)gv_alloc(nout + 1);
            if (s_parsed_gguf_full[s_nparsed_gguf]) zcopy(s_parsed_gguf_full[s_nparsed_gguf], nout + 1, out);
            s_nparsed_gguf++;
            s_unique_gguf++;
        }
    }
    if (chat_tmpl) gv_free(chat_tmpl);
    return arch[0] != 0;
}

/* Minimal JSON helpers */
static const char *json_find_key(const char *json, const char *key) {
    char pat[64];
    u32 i = 0, j;
    pat[i++] = '"';
    for (j = 0; key[j] && i + 3 < sizeof pat; j++) pat[i++] = key[j];
    pat[i++] = '"'; pat[i] = 0;
    for (i = 0; json[i]; i++) {
        u32 k = 0;
        while (pat[k] && json[i + k] == pat[k]) k++;
        if (!pat[k]) {
            i += k;
            while (json[i] == ' ' || json[i] == '\t' || json[i] == '\r' || json[i] == '\n') i++;
            if (json[i] == ':') return json + i + 1;
            return 0;
        }
    }
    return 0;
}

static u32 json_unescape_str(const char *p, char *out, u32 cap) {
    u32 o = 0;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') { if (out && cap) out[0] = 0; return 0; }
    p++;
    while (*p && *p != '"') {
        char c = *p++;
        if (c == '\\' && *p) {
            char e = *p++;
            if (e == 'n') c = '\n';
            else if (e == 'r') c = '\r';
            else if (e == 't') c = '\t';
            else if (e == '"') c = '"';
            else if (e == '\\') c = '\\';
            else if (e == '/') c = '/';
            else if (e == 'u') {
                u32 code = 0;
                for (int k = 0; k < 4 && *p; k++) {
                    char hc = *p++;
                    code <<= 4;
                    if (hc >= '0' && hc <= '9') code |= (u32)(hc - '0');
                    else if (hc >= 'a' && hc <= 'f') code |= (u32)(hc - 'a' + 10);
                    else if (hc >= 'A' && hc <= 'F') code |= (u32)(hc - 'A' + 10);
                }
                if (code > 0 && code < 128) c = (char)code;
                else if (code < 0x800) {
                    if (o + 2 < cap) { out[o++] = (char)(0xC0 | (code >> 6)); c = (char)(0x80 | (code & 63)); }
                    else c = '?';
                } else {
                    if (o + 3 < cap) { out[o++] = (char)(0xE0 | (code >> 12)); out[o++] = (char)(0x80 | ((code >> 6) & 63)); c = (char)(0x80 | (code & 63)); }
                    else c = '?';
                }
            } else c = e;
        }
        if (o + 1 < cap) out[o++] = c;
    }
    out[o] = 0;
    return o;
}

static u32 g_manifests_total = 0, g_manifests_complete = 0, g_manifests_missing_meta = 0, g_manifests_missing_weights = 0;

/* Properly parse manifest layers array item-by-item from raw text */
static int parse_manifest_layers(const wchar_t *manifest_path, const wchar_t *blobs_dir, const char *manifest_label,
                                 char *summary_out, u32 sum_cap, u32 *sys_cap_n, u32 *tmpl_cap_n, u32 *par_cap_n, u32 *gguf_par_n) {
    u32 n = 0;
    char *raw = gv_read(manifest_path, (1u << 20), &n);
    if (!raw) return 0;
    summary_out[0] = 0;
    zcat(summary_out, sum_cap, "Ollama model manifest ");
    zcat(summary_out, sum_cap, manifest_label);
    zcat(summary_out, sum_cap, "\n");

    /* Find "layers" array and iterate each object { ... } non-nested */
    const char *lp = json_find_key(raw, "layers");
    while (lp && *lp == ' ') lp++;
    if (!lp || *lp != '[') { gv_free(raw); return 0; }
    lp++;

    int missing_w = 0, missing_m = 0, have_model = 0;
    int guard = 0;
    while (*lp && *lp != ']' && guard++ < 64) {
        while (*lp == ' ' || *lp == '\t' || *lp == '\r' || *lp == '\n' || *lp == ',') lp++;
        if (*lp == ']') break;
        if (*lp != '{') { lp++; continue; }
        const char *obj_start = lp;
        int depth = 0, in_str = 0, esc = 0;
        while (*lp) {
            char c = *lp;
            if (esc) esc = 0;
            else if (in_str) {
                if (c == '\\') esc = 1;
                else if (c == '"') in_str = 0;
            } else {
                if (c == '"') in_str = 1;
                else if (c == '{') depth++;
                else if (c == '}') { depth--; if (depth == 0) { lp++; break; } }
            }
            lp++;
        }
        u32 obj_len = (u32)(lp - obj_start);
        if (obj_len > 8191) obj_len = 8191;
        char obj[8192];
        for (u32 q = 0; q < obj_len; q++) obj[q] = obj_start[q];
        obj[obj_len] = 0;

        char mtype[96] = "", dig[96] = "";
        u64 sz = 0;
        const char *mt = json_find_key(obj, "mediaType");
        const char *dg = json_find_key(obj, "digest");
        const char *sp = json_find_key(obj, "size");
        if (mt) json_unescape_str(mt, mtype, sizeof mtype);
        if (dg) json_unescape_str(dg, dig, sizeof dig);
        if (sp) { u64 v = 0; const char *p = sp; while (*p == ' ') p++; if (gv_u64(p, &v)) sz = v; }

        const char *kind = mtype;
        for (u32 q = 0; mtype[q]; q++) if (gv_starts(mtype + q, "image.")) kind = mtype + q + 6;

        const char *colon = dig;
        while (*colon && *colon != ':') colon++;
        const char *hexs = (*colon == ':') ? colon + 1 : dig;

        wchar_t mpath[MAX_PATH];
        u32 k = 0;
        while (blobs_dir[k] && k + 1 < MAX_PATH) { mpath[k] = blobs_dir[k]; k++; }
        if (k && mpath[k - 1] != L'\\') mpath[k++] = L'\\';
        const wchar_t *pre = L"sha256-";
        for (u32 q = 0; pre[q] && k + 1 < MAX_PATH; q++) mpath[k++] = pre[q];
        for (u32 q = 0; hexs[q] && k + 1 < MAX_PATH; q++) mpath[k++] = (wchar_t)(u8)hexs[q];
        mpath[k] = 0;

        DWORD attr = GetFileAttributesW(mpath);
        int exists = (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY));

        zcat(summary_out, sum_cap, "layer "); zcat(summary_out, sum_cap, kind);
        zcat(summary_out, sum_cap, " size="); putu(summary_out, sum_cap, sz);
        zcat(summary_out, sum_cap, " present="); zcat(summary_out, sum_cap, exists ? "1" : "0");
        zcat(summary_out, sum_cap, " digest_sha256="); zcat(summary_out, sum_cap, hexs);
        zcat(summary_out, sum_cap, "\n");

        if (gv_eq(kind, "model") || gv_eq(kind, "adapter") || gv_eq(kind, "projector")) {
            have_model = 1;
            if (!exists) missing_w++;
            else if (gv_eq(kind, "model")) {
                char *gsum = (char *)gv_alloc(32768);
                char first_line[1024];
                first_line[0] = 0;
                if (gsum && extract_gguf_summary(mpath, hexs, gsum, 32768, first_line, sizeof first_line)) {
                    *gguf_par_n += 1;
                    zcat(summary_out, sum_cap, "GGUF architecture and tokenizer metadata: ");
                    zcat(summary_out, sum_cap, first_line);
                    zcat(summary_out, sum_cap, "\n");
                    /* Also emit special tokens + template separately into RAG for precise retrieval */
                    if (contains_ci(gsum, "GGUF tokenizer.chat_template")) {
                        char tblock[40000];
                        tblock[0] = 0;
                        zcat(tblock, sizeof tblock, "Chat template and special control tokens for model ");
                        zcat(tblock, sizeof tblock, manifest_label);
                        zcat(tblock, sizeof tblock, ":\n");
                        zcatn(tblock, sizeof tblock, gsum, slen_c(gsum) > 8000 ? 8000 : slen_c(gsum));
                        gv3_rag_add_text(tblock, gv_len(tblock), manifest_label);
                    }
                }
                if (gsum) gv_free(gsum);
            }
        } else if (exists && sz < 65536) {
            u32 got = 0;
            char *bt = gv_read(mpath, 65536, &got);
            if (bt) {
                for (u32 q = 0; q < got; q++) if (bt[q] == 0) bt[q] = ' ';
                bt[got] = 0;
                if (gv_eq(kind, "system") && bt[0]) {
                    *sys_cap_n += 1;
                    zcat(summary_out, sum_cap, "SYSTEM prompt of model ");
                    zcat(summary_out, sum_cap, manifest_label);
                    zcat(summary_out, sum_cap, ":\n");
                    zcatn(summary_out, sum_cap, bt, slen_c(bt) > 4096 ? 4096 : slen_c(bt));
                    zcat(summary_out, sum_cap, "\n");
                    if ((contains_ci(bt, "BigDaddyG") || contains_ci(manifest_label, "bigdaddy")) && !s_persona_loaded) {
                        zcopy(s_persona, sizeof s_persona, bt);
                        s_persona_loaded = 1;
                    }
                } else if (gv_eq(kind, "template")) {
                    *tmpl_cap_n += 1;
                    zcat(summary_out, sum_cap, "Ollama chat TEMPLATE for ");
                    zcat(summary_out, sum_cap, manifest_label);
                    zcat(summary_out, sum_cap, ":\n");
                    zcatn(summary_out, sum_cap, bt, slen_c(bt) > 4096 ? 4096 : slen_c(bt));
                    zcat(summary_out, sum_cap, "\n");
                } else if (gv_eq(kind, "params")) {
                    *par_cap_n += 1;
                    zcat(summary_out, sum_cap, "Parameters (sampling/stop) for model ");
                    zcat(summary_out, sum_cap, manifest_label);
                    zcat(summary_out, sum_cap, ": ");
                    zcatn(summary_out, sum_cap, bt, slen_c(bt) > 2048 ? 2048 : slen_c(bt));
                    zcat(summary_out, sum_cap, "\n");
                }
                gv_free(bt);
            }
        } else if (!exists && (gv_eq(kind, "system") || gv_eq(kind, "params"))) {
            missing_m++;
        }
    }
    if (missing_w) g_manifests_missing_weights++;
    if (missing_m) g_manifests_missing_meta++;
    if (!missing_w && !missing_m) g_manifests_complete++;
    gv_free(raw);
    return have_model;
}


static void digest_ollama_store_dir(const char *root_dir, u32 *sys_c, u32 *tmpl_c, u32 *par_c, u32 *gguf_c, u32 *mf_c, u32 *doc_c) {
    wchar_t root_w[MAX_PATH], mdir_w[MAX_PATH], pat_w[MAX_PATH];
    u32 i = 0;
    for (u32 q = 0; root_dir[q] && i + 4 < MAX_PATH; q++) { root_w[i] = (wchar_t)(u8)root_dir[q]; mdir_w[i] = (wchar_t)(u8)root_dir[q]; i++; }
    root_w[i] = 0;
    if (i && mdir_w[i - 1] == L'\\') i--;
    mdir_w[i++] = L'\\';
    const wchar_t *ml = L"manifests";
    for (u32 q = 0; ml[q] && i + 1 < MAX_PATH; q++) mdir_w[i++] = ml[q];
    mdir_w[i] = 0;

    /* Build blobs dir wide */
    wchar_t bdir_w[MAX_PATH];
    u32 bi = 0;
    for (u32 q = 0; root_dir[q] && bi + 16 < MAX_PATH; q++) bdir_w[bi++] = (wchar_t)(u8)root_dir[q];
    if (bi && bdir_w[bi - 1] != L'\\') bdir_w[bi++] = L'\\';
    const wchar_t *bl = L"blobs";
    for (u32 q = 0; bl[q] && bi + 1 < MAX_PATH; q++) bdir_w[bi++] = bl[q];
    bdir_w[bi] = 0;

    /* Walk manifests recursively (bounded depth via FindFirstFileW stack) */
    {
        const u32 dir_stack_cap = 512u;
        wchar_t *stack_dir = (wchar_t *)gv_alloc((u64)dir_stack_cap * (u64)MAX_PATH * sizeof(wchar_t));
        u32 *stack_depth = (u32 *)gv_alloc((u64)dir_stack_cap * sizeof(u32));
        u32 sp = 0;
        if (!stack_dir || !stack_depth) {
            if (stack_dir) gv_free(stack_dir);
            if (stack_depth) gv_free(stack_depth);
            return;
        }
        for (u32 q = 0; mdir_w[q] && q < MAX_PATH - 1; q++) stack_dir[q] = mdir_w[q], stack_dir[q + 1] = 0;
        stack_depth[sp++] = 0;
        while (sp > 0) {
            sp--;
            wchar_t cur[MAX_PATH], pat[MAX_PATH];
            u32 o = 0;
            wchar_t *slot = stack_dir + (u64)sp * (u64)MAX_PATH;
            while (slot[o] && o + 8 < MAX_PATH) { cur[o] = slot[o]; o++; }
            cur[o] = 0;
            u32 d = stack_depth[sp];
            for (u32 q = 0; q <= o && q < MAX_PATH - 4; q++) pat[q] = cur[q];
            o = 0; while (pat[o]) o++;
            if (o && pat[o - 1] != L'\\') pat[o++] = L'\\';
            pat[o++] = L'*'; pat[o] = 0;
            WIN32_FIND_DATAW fd;
            HANDLE hf = FindFirstFileW(pat, &fd);
            if (hf == INVALID_HANDLE_VALUE) continue;
            do {
                if (fd.cFileName[0] == L'.') continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
                wchar_t full[MAX_PATH];
                u32 k = 0;
                while (cur[k] && k + 2 < MAX_PATH) { full[k] = cur[k]; k++; }
                if (k && full[k - 1] != L'\\') full[k++] = L'\\';
                for (u32 q = 0; fd.cFileName[q] && k + 1 < MAX_PATH; q++) full[k++] = fd.cFileName[q];
                full[k] = 0;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (d < 12 && sp < dir_stack_cap) {
                        wchar_t *dst = stack_dir + (u64)sp * (u64)MAX_PATH;
                        for (u32 q = 0; q <= k && q < MAX_PATH; q++) dst[q] = full[q];
                        stack_depth[sp++] = d + 1;
                    }
                } else {
                    char u8full[512], label[420];
                    wide_to_utf8_simple(full, u8full, sizeof u8full);
                    /* Label = path after \manifests\ */
                    label[0] = 0;
                    for (u32 q = 0; u8full[q]; q++) {
                        if (u8full[q] == '\\' && u8full[q+1] == 'm' && u8full[q+2] == 'a' && u8full[q+3] == 'n' && u8full[q+4] == 'i' && u8full[q+5] == 'f' && u8full[q+6] == 'e' && u8full[q+7] == 's' && u8full[q+8] == 't' && u8full[q+9] == 's' && u8full[q+10] == '\\') {
                            u32 s = 11, l = 0;
                            while (u8full[q + s] && l + 1 < sizeof label) label[l++] = u8full[q + s++];
                            label[l] = 0;
                            break;
                        }
                    }
                    if (!label[0]) zcopy(label, sizeof label, u8full);
                    /* Filter to model manifests (exclude sha256-* blobs or metadata) */
                    char *sum = (char *)gv_alloc(262144);
                    if (sum) {
                        g_manifests_total++;
                        if (!parse_manifest_layers(full, bdir_w, label, sum, 262144, sys_c, tmpl_c, par_c, gguf_c)) {
                            gv_free(sum);
                            continue;
                        }
                        gv3_rag_add_text(sum, gv_len(sum), label);
                        gv_free(sum);
                    }
                }
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
        gv_free(stack_dir);
        gv_free(stack_depth);
    }

    /* Top-level Modelfiles and key READMEs */
    {
        u32 o = 0;
        for (u32 q = 0; root_dir[q] && q + 4 < MAX_PATH; q++) pat_w[q] = (wchar_t)(u8)root_dir[q], o++;
        if (o && pat_w[o - 1] == L'\\') o--;
        pat_w[o++] = L'\\'; pat_w[o++] = L'*'; pat_w[o] = 0;
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(pat_w, &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
                char fullp[512], leaf[256];
                u32 k = 0, l = 0;
                for (u32 q = 0; root_dir[q] && k + 2 < sizeof fullp; q++) fullp[k++] = root_dir[q];
                if (k && fullp[k - 1] != '\\') fullp[k++] = '\\';
                for (u32 q = 0; fd.cFileName[q] && l < 250 && q < 250; q++) {
                    unsigned short c = fd.cFileName[q];
                    if (c < 128) { leaf[l++] = (char)c; fullp[k++] = (char)c; }
                }
                leaf[l] = 0; fullp[k] = 0;
                if (gv_starts(leaf, "Modelfile") || gv_starts(leaf, "modelfile")) {
                    if (gv3_rag_add_file(fullp, (1u << 20))) *mf_c += 1;
                } else if (gv_starts(leaf, "README") || gv_eq(leaf, "QUICK-START-GUIDE.md") || gv_eq(leaf, "INDEX-START-HERE.md") || gv_eq(leaf, "CHEETAH-STEALTH-README.md") || gv_eq(leaf, "family_detection_map.json")) {
                    if (*doc_c < 120 && gv3_rag_add_file(fullp, (1u << 20))) *doc_c += 1;
                }
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
    }
}

/* Recover BigDaddyG persona from Modelfiles if system blob was missing on manifests */
static void recover_persona_from_modelfiles(const char *root_dir) {
    wchar_t pat[MAX_PATH];
    u32 o = 0;
    for (u32 q = 0; root_dir[q] && q + 4 < MAX_PATH; q++) pat[q] = (wchar_t)(u8)root_dir[q], o++;
    if (o && pat[o - 1] != L'\\') o--;
    pat[o++] = L'\\'; pat[o++] = L'*'; pat[o] = 0;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        char leaf[256], fullp[512], lbl[300];
        u32 l = 0, k = 0;
        for (u32 q = 0; root_dir[q] && k + 2 < sizeof fullp; q++) fullp[k++] = root_dir[q];
        if (k && fullp[k - 1] != '\\') fullp[k++] = '\\';
        for (u32 q = 0; fd.cFileName[q] && l < 250; q++) {
            unsigned short c = fd.cFileName[q];
            if (c < 128) { leaf[l++] = (char)c; fullp[k++] = (char)c; }
        }
        leaf[l] = 0; fullp[k] = 0;
        if (!gv_starts(leaf, "Modelfile")) continue;
        zcopy(lbl, sizeof lbl, "System prompt and parameters from ");
        zcat(lbl, sizeof lbl, leaf);
        u32 n = 0;
        wchar_t *w = gv_wide(fullp);
        char *txt = w ? gv_read(w, (1u << 20), &n) : 0;
        if (w) gv_free(w);
        if (txt && n) {
            txt[n] = 0;
            /* Extract SYSTEM text (support triple quotes) */
            const char *sp = txt;
            while (*sp) {
                if ((sp == txt || sp[-1] == '\n') && (sp[0] == 'S' || sp[0] == 's') && sp[1] == 'Y' || sp[1] == 'y') {
                    /* Check case-insensitively for "SYSTEM " */
                    char head[7];
                    for (int q = 0; q < 6; q++) head[q] = (char)lowc(sp[q]);
                    head[6] = 0;
                    if (gv_eq(head, "system") && sp[6] == ' ') {
                        const char *b = sp + 7;
                        char body[16384];
                        body[0] = 0;
                        if (b[0] == '"' && b[1] == '"' && b[2] == '"') {
                            b += 3;
                            while (*b == '\r' || *b == '\n') b++;
                            u32 bn = 0;
                            while (*b && !(b[0] == '"' && b[1] == '"' && b[2] == '"') && bn + 1 < sizeof body) body[bn++] = *b++;
                            while (bn > 0 && (body[bn-1] == '\r' || body[bn-1] == '\n')) bn--;
                            body[bn] = 0;
                            sp = b;
                        } else {
                            u32 bn = 0;
                            while (*b && *b != '\n' && *b != '\r' && bn + 1 < sizeof body) body[bn++] = *b++;
                            body[bn] = 0;
                            while (*b && *b != '\n') b++;
                            sp = b;
                        }
                        if (body[0]) {
                            char *sb = (char *)gv_alloc(32768);
                            if (sb) {
                                sb[0] = 0;
                                zcat(sb, 32768, lbl);
                                zcat(sb, 32768, ":\n");
                                zcat(sb, 32768, body);
                                zcat(sb, 32768, "\n");
                                gv3_rag_add_text(sb, gv_len(sb), lbl);
                                gv_free(sb);
                            }
                            if (contains_ci(body, "BigDaddyG") || contains_ci(leaf, "bigdaddy")) {
                                if (!s_persona_loaded) {
                                    zcopy(s_persona, sizeof s_persona, body);
                                    s_persona_loaded = 1;
                                }
                            }
                        }
                    } else sp++;
                } else sp++;
            }
            gv_free(txt);
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
}

int gv3_ollama_digest(const wchar_t *mind_root, const char *dir, char *report, u32 cap) {
    if (report && cap) report[0] = 0;
    if (!gv3_rag_bind(mind_root)) return 0;
    return gv3_rcad_digest_store(mind_root, dir, report, cap);
}

/* ================= Local Ollama HTTP RAG bridge via curl.exe ================= */

static int run_curl_post(const wchar_t *json_file, char *out, u32 cap, u32 *out_len, DWORD timeout_ms, int *exit_code) {
    SECURITY_ATTRIBUTES sa;
    HANDLE rd = 0, wr = 0, nul = INVALID_HANDLE_VALUE;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t wcmd[4096];
    const wchar_t *curl = L"C:\\Windows\\System32\\curl.exe";
    const wchar_t *url = L"http://127.0.0.1:11434/api/chat";
    u32 p = 0;
    char *total = (char *)gv_alloc(65536);
    DWORD used = 0;

    if (!total) return 0;
    sa.nLength = sizeof sa; sa.lpSecurityDescriptor = 0; sa.bInheritHandle = 1;
    if (out && cap) out[0] = 0;
    if (out_len) *out_len = 0;
    if (exit_code) *exit_code = 1;
    if (GetFileAttributesW(curl) == INVALID_FILE_ATTRIBUTES) { gv_free(total); return 0; }

    if (!CreatePipe(&rd, &wr, &sa, 0)) { gv_free(total); return 0; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, 0);

    for (u32 j = 0; curl[j] && p + 2 < 4090; j++) wcmd[p++] = curl[j];
    const wchar_t *mid = L" -sS --max-time 110 -H Content-Type:application/json --data-binary @";
    for (u32 j = 0; mid[j] && p + 1 < 4090; j++) wcmd[p++] = mid[j];
    for (u32 j = 0; json_file[j] && p + 1 < 4090; j++) {
        if (json_file[j] == L' ') break; /* paths in mind root without spaces are standard */
        wcmd[p++] = json_file[j];
    }
    wcmd[p++] = L' ';
    for (u32 j = 0; url[j] && p + 1 < 4090; j++) wcmd[p++] = url[j];
    wcmd[p] = 0;

    gv_zero(&si, sizeof si); gv_zero(&pi, sizeof pi);
    si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr; si.hStdError = wr;
    si.hStdInput = (nul != INVALID_HANDLE_VALUE) ? nul : GetStdHandle(STD_INPUT_HANDLE);

    if (!CreateProcessW(0, wcmd, 0, 0, 1, CREATE_NO_WINDOW, 0, 0, &si, &pi)) {
        if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
        CloseHandle(rd); CloseHandle(wr);
        gv_free(total);
        return 0;
    }
    CloseHandle(wr);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);

    DWORD start = GetTickCount();
    for (;;) {
        DWORD avail = 0;
        if (GetTickCount() - start >= timeout_ms) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            break;
        }
        if (!PeekNamedPipe(rd, 0, 0, 0, &avail, 0)) {
            if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) break;
            Sleep(10);
            continue;
        }
        if (!avail) {
            if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) {
                while (used < 65535) {
                    DWORD r = 0;
                    if (!ReadFile(rd, total + used, (DWORD)(65535 - used), &r, 0) || !r) break;
                    used += r;
                }
                break;
            }
            Sleep(10);
            continue;
        }
        DWORD to_read = avail > (DWORD)(65535 - used) ? (DWORD)(65535 - used) : avail;
        if (to_read) {
            DWORD r = 0;
            if (!ReadFile(rd, total + used, to_read, &r, 0) || !r) break;
            used += r;
        }
    }
    total[used] = 0;
    GetExitCodeProcess(pi.hProcess, (DWORD *)exit_code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(rd);
    if (out && cap) {
        u32 n = used < cap - 1 ? used : cap - 1;
        for (u32 i = 0; i < n; i++) out[i] = total[i];
        out[n] = 0;
    }
    if (out_len) *out_len = used;
    gv_free(total);
    return 1;
}

static void json_escape_into(char *out, u32 cap, const char *s) {
    u32 o = 0;
    for (u32 i = 0; s && s[i] && o + 6 < cap; i++) {
        char c = s[i];
        if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = c; }
        else if (c == '\n') { out[o++] = '\\'; out[o++] = 'n'; }
        else if (c == '\r') { out[o++] = '\\'; out[o++] = 'r'; }
        else if (c == '\t') { out[o++] = '\\'; out[o++] = 't'; }
        else if ((u8)c < 32) out[o++] = ' ';
        else out[o++] = c;
    }
    out[o] = 0;
}

int gv3_ollama_rag_chat(const wchar_t *mind_root, const char *model, const char *question,
                        char *answer, u32 acap, char *report, u32 rcap, char *why, u32 wcap) {
    Gv3RagHit hits[GV3_RAG_TOP_MAX];
    u32 nh;
    char *persona, *ctx, *req_body, *resp, *sysp;
    wchar_t tmp_path[MAX_PATH];
    int exit_code = 1;
    u32 resp_n = 0;

    if (answer && acap) answer[0] = 0;
    if (report && rcap) report[0] = 0;
    if (why && wcap) why[0] = 0;
    if (!question || !question[0]) { zcopy(why, wcap, "ollama RAG chat needs a question"); return GV3_RAG_ARGS; }
    if (!model || !model[0]) model = "tinyllama:latest";

    if (!s_bound || (mind_root && mind_root[0] != s_rag_root[0])) gv3_rag_bind(mind_root);

    persona = (char *)gv_alloc(8192);
    ctx = (char *)gv_alloc(32768);
    req_body = (char *)gv_alloc(80000);
    resp = (char *)gv_alloc(64000);
    sysp = (char *)gv_alloc(32768);
    if (!persona || !ctx || !req_body || !resp || !sysp) {
        if (persona) gv_free(persona); if (ctx) gv_free(ctx); if (req_body) gv_free(req_body); if (resp) gv_free(resp); if (sysp) gv_free(sysp);
        return GV3_RAG_OOM;
    }
    persona[0] = 0;
    gv3_bigdaddy_persona(persona, 8192);
    if (!persona[0]) zcopy(persona, 8192, "You are an expert assistant optimized for fast, focused work. Answer directly and concisely, lead with the direct answer.");

    nh = gv3_rag_query(question, 5, hits);
    ctx[0] = 0;
    zcat(ctx, 32768, "Grounded context retrieved from local model store and documents:\n");
    for (u32 i = 0; i < nh; i++) {
        zcat(ctx, 32768, "\n[Source ");
        putu(ctx, 32768, i + 1);
        zcat(ctx, 32768, ": ");
        zcat(ctx, 32768, hits[i].source);
        zcat(ctx, 32768, "]\n");
        zcatn(ctx, 32768, hits[i].text, slen_c(hits[i].text) < 600 ? slen_c(hits[i].text) : 600);
        zcat(ctx, 32768, "\n");
    }

    sysp[0] = 0;
    zcatn(sysp, 32768, persona, slen_c(persona) > 6000 ? 6000 : slen_c(persona));
    zcat(sysp, 32768, "\n\nUse the following retrieved context when relevant. Lead with the direct answer. If the context lacks the information, state that clearly.\n\n");
    zcatn(sysp, 32768, ctx, slen_c(ctx) > 22000 ? 22000 : slen_c(ctx));

    req_body[0] = 0;
    {
        char *esc = (char *)gv_alloc(40000);
        if (esc) {
            zcat(req_body, 80000, "{\"model\":\"");
            json_escape_into(esc, 40000, model);
            zcat(req_body, 80000, esc);
            zcat(req_body, 80000, "\",\"stream\":false,\"messages\":[{\"role\":\"system\",\"content\":\"");
            json_escape_into(esc, 40000, sysp);
            zcatn(req_body, 80000, esc, 39000);
            zcat(req_body, 80000, "\"},{\"role\":\"user\",\"content\":\"");
            json_escape_into(esc, 40000, question);
            zcat(req_body, 80000, esc);
            zcat(req_body, 80000, "\"}],\"options\":{\"num_predict\":320,\"temperature\":0.3}}\n");
            gv_free(esc);
        }
    }

    join_w(tmp_path, MAX_PATH, s_rag_root, "ollama_rag_req.json");
    if (!gv_write(tmp_path, req_body, slen_c(req_body))) {
        gv_free(persona); gv_free(ctx); gv_free(req_body); gv_free(resp); gv_free(sysp);
        zcopy(why, wcap, "could not write temporary Ollama request JSON");
        return GV3_RAG_IO;
    }
    int ok = run_curl_post(tmp_path, resp, 64000, &resp_n, 120000, &exit_code);
    DeleteFileW(tmp_path);
    if (!ok || exit_code != 0) {
        if (report && rcap) { report[0] = 0; zcat(report, rcap, "OLLAMA_HTTP_TRANSPORT=FAIL\nEXTERNAL_RUNTIME_REQUIRED=1\nEXTERNAL_TOOL=curl.exe\n"); }
        zcopy(why, wcap, "external curl transport to Ollama failed (server unreachable or timed out)");
        gv_free(persona); gv_free(ctx); gv_free(req_body); gv_free(resp); gv_free(sysp);
        return GV3_RAG_HTTP_FAIL;
    }
    if (contains_ci(resp, "\"error\"") && !contains_ci(resp, "\"content\"")) {
        char emsg[512];
        const char *ep = json_find_key(resp, "error");
        json_unescape_str(ep ? ep : "\"\"", emsg, sizeof emsg);
        if (report && rcap) { report[0] = 0; zcat(report, rcap, "OLLAMA_API_ERROR="); zcat(report, rcap, emsg); zcat(report, rcap, "\nEXTERNAL_RUNTIME_REQUIRED=1\n"); }
        zcopy(why, wcap, emsg[0] ? emsg : "Ollama returned an error");
        gv_free(persona); gv_free(ctx); gv_free(req_body); gv_free(resp); gv_free(sysp);
        return contains_ci(emsg, "not found") ? GV3_RAG_OLLAMA_MODEL_MISSING : GV3_RAG_HTTP_FAIL;
    }
    const char *cp = json_find_key(resp, "content");
    if (cp) {
        char *content = (char *)gv_alloc(32768);
        if (content) {
            json_unescape_str(cp, content, 32768);
            const char *stops[4] = { "<|eot_id|>", "<|end|>", "</s>", "<|im_end|>" };
            for (int s = 0; s < 4; s++) {
                for (char *pos = content; *pos; pos++) {
                    if (gv_starts(pos, stops[s])) { *pos = 0; break; }
                }
            }
            if (answer && acap) zcopy(answer, acap, content);
            if (report && rcap) {
                report[0] = 0;
                zcat(report, rcap, "OLLAMA_CHAT_STATUS=OK\nRAG_LLM_MODEL="); zcat(report, rcap, model);
                zcat(report, rcap, "\nRAG_CONTEXT_CHUNKS="); putu(report, rcap, nh);
                zcat(report, rcap, "\nEXTERNAL_RUNTIME_REQUIRED=1\nEXTERNAL_TOOL=curl.exe\nEXTERNAL_SERVER=Ollama(127.0.0.1:11434)\nKERNEL32_ONLY=1\nCRT_DEPENDENCIES=0\nGENESIS_INVENTED=0\n");
            }
            gv_free(content);
            gv_free(persona); gv_free(ctx); gv_free(req_body); gv_free(resp); gv_free(sysp);
            return answer && answer[0] ? GV3_RAG_OK : GV3_RAG_HTTP_FAIL;
        }
    }
    if (report && rcap) { report[0] = 0; zcat(report, rcap, "OLLAMA_RAW_RESPONSE="); zcatn(report, rcap, resp, resp_n > 1500 ? 1500 : resp_n); }
    zcopy(why, wcap, "could not parse message.content from Ollama response");
    gv_free(persona); gv_free(ctx); gv_free(req_body); gv_free(resp); gv_free(sysp);
    return GV3_RAG_HTTP_FAIL;
}

/* ================= Mind command dispatcher ================= */

int gv3_ollama_rag_cmd(const wchar_t *mind_root, const char *head, const char *args,
                       char *out, u32 cap, int *accepted, char *why, u32 why_cap) {
    if (!head || !out || cap < 256 || !accepted) return 0;
    out[0] = 0; *accepted = 0;
    if (why && why_cap) why[0] = 0;
    {
        int same = 1;
        u32 i = 0;
        if (mind_root) {
            while (mind_root[i] && s_rag_root[i] && mind_root[i] == s_rag_root[i]) i++;
            if (mind_root[i] || s_rag_root[i]) same = 0;
        }
        if (!s_bound || !same) {
            if (!gv3_rag_bind(mind_root)) { zcopy(why, why_cap, "could not bind RAG store to mind root"); return 1; }
        }
    }

    if (gv_eq(head, "rag-status")) {
        u32 c = 0, f = 0; u64 b = 0; int ld = 0;
        gv3_rag_stats(&c, &f, &b, &ld);
        zcat(out, cap, "rag_chunks "); putu(out, cap, c); zcat(out, cap, "\n");
        zcat(out, cap, "rag_sources "); putu(out, cap, f); zcat(out, cap, "\n");
        zcat(out, cap, "rag_persisted_bytes "); putu(out, cap, b); zcat(out, cap, "\n");
        zcat(out, cap, "rag_index_loaded "); putu(out, cap, ld ? 1 : 0); zcat(out, cap, "\n");
        zcat(out, cap, "RAG_CONTEXT_RESCAN=0\nRAG_PREBUILT_INDEX=1\nRAG_BUDGET_FULL=");
        zcat(out, cap, s_budget_full ? "1" : "0");
        zcat(out, cap, "\nRETAINED_INTELLIGENCE_BYTES_MAX=52428800\nKERNEL32_ONLY=1\nCRT_DEPENDENCIES=0\n");
        *accepted = 1;
        return 1;
    }

    if (gv_eq(head, "rag-add")) {
        if (!args || !args[0]) { zcopy(why, why_cap, "rag-add needs a file path or directory"); return 1; }
        if (gv3_rag_add_file(args, (4u << 20))) {
            zcat(out, cap, "added 1\nanswer indexed ");
            zcat(out, cap, args);
            zcat(out, cap, "\n");
            *accepted = 1;
        } else zcopy(why, why_cap, "file could not be read or added to RAG index");
        return 1;
    }

    if (gv_eq(head, "rag-search") || gv_eq(head, "rag-query")) {
        Gv3RagHit h[GV3_RAG_TOP_MAX];
        u32 nh = gv3_rag_query(args, 5, h);
        if (!nh) { zcopy(why, why_cap, "no grounded chunks matched the query"); return 1; }
        for (u32 i = 0; i < nh; i++) {
            zcat(out, cap, "hit "); putu(out, cap, i + 1);
            zcat(out, cap, " score "); putu(out, cap, h[i].score);
            zcat(out, cap, " source "); zcat(out, cap, h[i].source);
            zcat(out, cap, "\n");
            zcat(out, cap, "excerpt "); zcatn(out, cap, h[i].text, slen_c(h[i].text) > 300 ? 300 : slen_c(h[i].text));
            zcat(out, cap, "\n");
        }
        zcat(out, cap, "RAG_CONTEXT_RESCAN=0\nRAG_HITS="); putu(out, cap, nh); zcat(out, cap, "\n");
        *accepted = 1;
        return 1;
    }

    if (gv_eq(head, "rag-ask") || gv_eq(head, "rag")) {
        Gv3RagHit h[5];
        u32 hn = 5, top = 0;
        char ans[1600];
        ans[0] = 0;
        if (!args || !args[0]) { zcopy(why, why_cap, "rag-ask needs a question"); return 1; }
        {
            char sf_rep[8192], sf_why[256];
            sf_rep[0] = sf_why[0] = 0;
            int src = gv3_sem_facts_answer(args, sf_rep, sizeof sf_rep, sf_why, sizeof sf_why);
            if (src == GV3SF_ANSWERED) {
                /* Extract answer line from sf_rep */
                const char *rp = sf_rep;
                while (*rp) {
                    if (gv_ieq(rp, "answer") && rp[6] == ' ') {
                        const char *ap = rp + 7; u32 an = 0; char abuf[1200];
                        while (ap[an] && ap[an] != '\n' && an + 1 < sizeof abuf) { abuf[an] = ap[an]; an++; }
                        while (an > 0 && (abuf[an-1] == '\r' || abuf[an-1] == '\n' || abuf[an-1] == ' ')) an--;
                        abuf[an] = 0;
                        if (an) {
                            zcat(out, cap, "answer "); zcat(out, cap, abuf); zcat(out, cap, "\nfinal_answer "); zcat(out, cap, abuf);
                            zcat(out, cap, "\n"); zcat(out, cap, sf_rep);
                            *accepted = 1;
                            return 1;
                        }
                        break;
                    }
                    while (*rp && *rp != '\n') rp++;
                    if (*rp == '\n') rp++;
                }
            } else if (src == GV3SF_CONFLICT) {
                zcopy(why, why_cap, sf_why[0] ? sf_why : "conflicting semantic evidence for the requested fact");
                return 1;
            }
        }
        if (gv3_rag_answer(args, ans, sizeof ans, h, &hn, &top)) {
            zcat(out, cap, "answer "); zcat(out, cap, ans); zcat(out, cap, "\nfinal_answer "); zcat(out, cap, ans); zcat(out, cap, "\n");
            zcat(out, cap, "grounded 1\nRAG_GROUNDED=1\nRAG_TOP_SCORE="); putu(out, cap, top);
            zcat(out, cap, "\nRAG_HITS="); putu(out, cap, hn);
            for (u32 i = 0; i < hn && i < 3; i++) {
                zcat(out, cap, "\nrag_source "); zcat(out, cap, h[i].source);
            }
            zcat(out, cap, "\nRAG_PREBUILT_INDEX=1\nRAG_INDEX_RELOADED_FROM_DISK="); putu(out, cap, s_loaded_disk ? 1 : 0);
            zcat(out, cap, "\nRAG_PREBUILT_INDEX=1\nRAG_INDEX_RELOADED_FROM_DISK="); putu(out, cap, s_loaded_disk ? 1 : 0);
            zcat(out, cap, "\nRAG_PREBUILT_INDEX=1\nRAG_INDEX_RELOADED_FROM_DISK="); putu(out, cap, s_loaded_disk ? 1 : 0);
            zcat(out, cap, "\nRAG_CONTEXT_RESCAN=0\nKERNEL32_ONLY=1\nEXTERNAL_RUNTIME_REQUIRED=0\nEXTERNAL_MODEL_REQUIRED=0\nMODEL_WEIGHTS_RECONSTRUCTED=0\nGENESIS_INVENTED=0\n");
            *accepted = 1;
        } else {
            zcat(out, cap, "RAG_GROUNDED=0\nRAG_NO_GROUNDING=1\n");
            zcopy(why, why_cap, "no grounded evidence in the RAG store answers the question");
            return 1; /* abstain */
        }
        return 1;
    }

    if (gv_eq(head, "ollama-status") || gv_eq(head, "ollama-digest") || gv_eq(head, "ollama-ingest")) {
        char *rep = (char *)gv_alloc(16384);
        if (!rep) { zcopy(why, why_cap, "out of memory"); return 1; }
        int ok = gv3_ollama_digest(mind_root, args, rep, 16384);
        if (ok) {
            if (gv_eq(head, "ollama-status")) zcat(out, cap, "OLLAMA_STATUS=1\n");
            zcat(out, cap, rep);
            *accepted = 1;
        } else zcopy(why, why_cap, "Ollama model store could not be digested");
        gv_free(rep);
        return 1;
    }

    if (gv_eq(head, "ollama-persona")) {
        char p[8192], flat[8192];
        u32 fo = 0;
        if (!s_persona_loaded) load_persona_file();
        if (gv3_bigdaddy_persona(p, sizeof p)) {
            const char *q = p;
            while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
            while (*q && fo + 2 < sizeof flat) {
                char ch = *q++;
                if (ch == '\r' || ch == '\n') {
                    while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
                    if (fo > 0 && flat[fo - 1] != ' ') flat[fo++] = ' ';
                } else {
                    flat[fo++] = ch;
                }
            }
            while (fo > 0 && flat[fo - 1] == ' ') fo--;
            flat[fo] = 0;
            zcat(out, cap, "persona_captured 1\nanswer ");
            zcat(out, cap, flat);
            zcat(out, cap, "\n");
            *accepted = 1;
        } else zcopy(why, why_cap, "no BigDaddyG persona captured yet; run ollama-digest first");
        return 1;
    }

    if (gv_eq(head, "ollama-rag") || gv_eq(head, "ollama-chat") || gv_eq(head, "speak")) {
        char model[128], question[2048];
        const char *p = args ? args : "";
        u32 m = 0;
        while (*p == ' ' || *p == '\t') p++;
        /* Syntax: ollama-rag [model] <question>. If first token looks like a model (contains ':' or known model name) treat as model */
        while (*p && *p != ' ' && *p != '\t' && m + 1 < sizeof model) model[m++] = *p++;
        model[m] = 0;
        while (*p == ' ' || *p == '\t') p++;
        zcopy(question, sizeof question, p);
        if (!question[0]) { zcopy(question, sizeof question, model); model[0] = 0; }
        if (!model[0]) zcopy(model, sizeof model, "tinyllama:latest");

        char *ans = (char *)gv_alloc(16384), *rep = (char *)gv_alloc(8192);
        char wbuf[512];
        wbuf[0] = 0;
        int rc = gv3_ollama_rag_chat(mind_root, model, question, ans, 16384, rep, 8192, wbuf, sizeof wbuf);
        if (rc == GV3_RAG_OK) {
            char *tmp = (char *)gv_alloc(cap);
            if (tmp) {
                tmp[0] = 0;
                zcat(tmp, cap, "answer "); zcat(tmp, cap, ans); zcat(tmp, cap, "\nfinal_answer "); zcat(tmp, cap, ans); zcat(tmp, cap, "\n");
                zcat(tmp, cap, rep);
                zcopy(out, cap, tmp);
                gv_free(tmp);
            } else {
                zcat(out, cap, "answer "); zcat(out, cap, ans); zcat(out, cap, "\n");
            }
            *accepted = 1;
            gv_free(ans); gv_free(rep);
        } else {
            if (rep && rep[0]) zcat(out, cap, rep);
            zcopy(why, why_cap, wbuf[0] ? wbuf : "Ollama RAG chat failed");
            if (ans) gv_free(ans);
            if (rep) gv_free(rep);
        }
        return 1;
    }

    return 0;
}
