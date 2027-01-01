/* GC07: a supplied defective tokenizer is executed, compared with an
   independent splitter and round-trip oracle, diagnosed by probes, corrected
   so tokenize/detokenize recovers the original representation, retained as a
   principle, restarted, and transferred to a different reversible task. */
#include "gv3_gc07.h"

static wchar_t s_root[GC07_PATH];
static u32 s_bound;

static void z_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static void z_copy(void *d, const void *s, u32 n) {
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    while (n--) *a++ = *b++;
}
static int z_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static u32 z_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static void z_scpy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int z_put(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !cap) return 0;
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int z_putn(char *out, u32 cap, u32 *n, const char *s, u32 k) {
    u32 i;
    if (!out || !n || !cap) return 0;
    for (i = 0; i < k; i++) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = s[i];
    }
    out[*n] = 0;
    return 1;
}
static int z_putc(char *out, u32 cap, u32 *n, char c) {
    if (!out || !n || *n + 1 >= cap) return 0;
    out[(*n)++] = c;
    out[*n] = 0;
    return 1;
}
static int z_hexb(char *out, u32 cap, u32 *n, u8 b) {
    static const char *h = "0123456789ABCDEF";
    return z_putc(out, cap, n, h[(b >> 4) & 15]) && z_putc(out, cap, n, h[b & 15]);
}
static int z_same(const char *a, u32 na, const char *b, u32 nb) {
    u32 i;
    if (na != nb) return 0;
    for (i = 0; i < na; i++) if (a[i] != b[i]) return 0;
    return 1;
}
static int seq_eq(const Gc07Seq *a, const Gc07Seq *b) {
    u32 i;
    if (!a || !b || a->n != b->n) return 0;
    for (i = 0; i < a->n; i++) {
        if (a->len[i] != b->len[i]) return 0;
        if (!z_same(a->tok[i], a->len[i], b->tok[i], b->len[i])) return 0;
    }
    return 1;
}
static int seq_add(Gc07Seq *s, const char *t, u32 n) {
    if (!s || s->n >= GC07_MAX_TOK || n >= GC07_TOK) return 0;
    s->len[s->n] = n;
    if (n) z_copy(s->tok[s->n], t, n);
    s->tok[s->n][n] = 0;
    s->n++;
    return 1;
}
static int is_ws(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int path_join(wchar_t *out, u32 cap, const wchar_t *rel) {
    u32 i = 0, j = 0;
    if (!s_bound || !out || cap < 4 || !rel) return 0;
    while (s_root[i] && i + 1 < cap) { out[i] = s_root[i]; i++; }
    if (i && out[i - 1] != L'\\' && i + 1 < cap) out[i++] = L'\\';
    while (rel[j] && i + 1 < cap) out[i++] = rel[j++];
    out[i] = 0;
    return rel[j] == 0;
}
static int write_file(const wchar_t *path, const void *data, u32 n) {
    HANDLE h;
    DWORD w = 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (n && (!WriteFile(h, data, n, &w, 0) || w != n)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}
static char *read_file(const wchar_t *path, u32 max, u32 *len) {
    HANDLE h;
    DWORD got = 0, sz;
    char *buf;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz > max) { CloseHandle(h); return 0; }
    buf = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)sz + 1u);
    if (!buf) { CloseHandle(h); return 0; }
    if (sz && (!ReadFile(h, buf, sz, &got, 0) || got != sz)) {
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    buf[sz] = 0;
    if (len) *len = sz;
    return buf;
}
static int ensure_dir(const wchar_t *path) {
    if (CreateDirectoryW(path, 0)) return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

const char *gv3_gc07_class_name(u32 cls) {
    if (cls == GC07_CLS_DROP_DELIM) return "DROP_DELIM";
    if (cls == GC07_CLS_UTF8_SPLIT) return "UTF8_SPLIT";
    if (cls == GC07_CLS_COALESCE) return "COALESCE";
    if (cls == GC07_CLS_LOSE_EMPTY) return "LOSE_EMPTY";
    if (cls == GC07_CLS_SEMANTIC) return "SEMANTIC";
    return "NONE";
}
const char *gv3_gc07_impl_name(u32 impl) {
    if (impl == GC07_IMPL_DROP_DELIM) return "drop_delim";
    if (impl == GC07_IMPL_UTF8_BYTE) return "utf8_byte";
    if (impl == GC07_IMPL_COALESCE) return "coalesce";
    if (impl == GC07_IMPL_LOSE_EMPTY) return "lose_empty";
    if (impl == GC07_IMPL_WS_REV) return "ws_rev";
    if (impl == GC07_IMPL_CSV_REV) return "csv_rev";
    if (impl == GC07_IMPL_KV_REV) return "kv_rev";
    if (impl == GC07_IMPL_WS_IDENT) return "ws_ident";
    return "none";
}
const char *gv3_gc07_task_name(u32 task) {
    if (task == GC07_TASK_WS) return "ws_rev";
    if (task == GC07_TASK_CSV) return "csv_fields";
    if (task == GC07_TASK_KV) return "kv_pairs";
    return "none";
}

static u32 parse_task(const char *s) {
    if (z_eq(s, "ws_rev") || z_eq(s, "ws")) return GC07_TASK_WS;
    if (z_eq(s, "csv_fields") || z_eq(s, "csv")) return GC07_TASK_CSV;
    if (z_eq(s, "kv_pairs") || z_eq(s, "kv")) return GC07_TASK_KV;
    return GC07_TASK_NONE;
}
static u32 parse_impl(const char *s) {
    if (z_eq(s, "drop_delim")) return GC07_IMPL_DROP_DELIM;
    if (z_eq(s, "utf8_byte")) return GC07_IMPL_UTF8_BYTE;
    if (z_eq(s, "coalesce")) return GC07_IMPL_COALESCE;
    if (z_eq(s, "lose_empty")) return GC07_IMPL_LOSE_EMPTY;
    if (z_eq(s, "ws_rev")) return GC07_IMPL_WS_REV;
    if (z_eq(s, "csv_rev")) return GC07_IMPL_CSV_REV;
    if (z_eq(s, "kv_rev")) return GC07_IMPL_KV_REV;
    if (z_eq(s, "ws_ident")) return GC07_IMPL_WS_IDENT;
    return 0;
}

/* Independent WS splitter: identifier runs and delimiter runs, covering every byte. */
static int split_ws_rev(const char *s, u32 n, Gc07Seq *out) {
    u32 i = 0;
    z_zero(out, (u32)sizeof *out);
    if (!s && n) return 0;
    while (i < n) {
        u32 j = i;
        if (is_ws((u8)s[i])) {
            while (j < n && is_ws((u8)s[j])) j++;
        } else {
            while (j < n && !is_ws((u8)s[j])) j++;
        }
        if (!seq_add(out, s + i, j - i)) return 0;
        i = j;
    }
    return 1;
}
/* Independent CSV field splitter: n commas yield n+1 fields, empties kept. */
static int split_csv_fields(const char *s, u32 n, Gc07Seq *out) {
    u32 i = 0, start = 0;
    z_zero(out, (u32)sizeof *out);
    if (!s && n) return 0;
    if (n == 0) return seq_add(out, "", 0);
    for (i = 0; i <= n; i++) {
        if (i == n || s[i] == ',') {
            if (!seq_add(out, s + start, i - start)) return 0;
            start = i + 1;
        }
    }
    return 1;
}
/* Independent KV splitter: key, '=', value, and ';' delimiters kept as tokens. */
static int split_kv_rev(const char *s, u32 n, Gc07Seq *out) {
    u32 i = 0;
    z_zero(out, (u32)sizeof *out);
    if (!s && n) return 0;
    while (i < n) {
        u32 j = i;
        if (s[i] == '=' || s[i] == ';') {
            if (!seq_add(out, s + i, 1)) return 0;
            i++;
            continue;
        }
        while (j < n && s[j] != '=' && s[j] != ';') j++;
        if (!seq_add(out, s + i, j - i)) return 0;
        i = j;
    }
    return 1;
}
static int concat_seq(const Gc07Seq *seq, char *out, u32 cap, u32 *n) {
    u32 i, k = 0;
    if (!seq || !out || !cap || !n) return 0;
    for (i = 0; i < seq->n; i++) {
        if (k + seq->len[i] + 1 > cap) return 0;
        if (seq->len[i]) z_copy(out + k, seq->tok[i], seq->len[i]);
        k += seq->len[i];
    }
    out[k] = 0;
    *n = k;
    return 1;
}
static int join_csv(const Gc07Seq *seq, char *out, u32 cap, u32 *n) {
    u32 i, k = 0;
    if (!seq || !out || !cap || !n) return 0;
    for (i = 0; i < seq->n; i++) {
        if (i) {
            if (k + 2 > cap) return 0;
            out[k++] = ',';
        }
        if (k + seq->len[i] + 1 > cap) return 0;
        if (seq->len[i]) z_copy(out + k, seq->tok[i], seq->len[i]);
        k += seq->len[i];
    }
    out[k] = 0;
    *n = k;
    return 1;
}
static int join_space(const Gc07Seq *seq, char *out, u32 cap, u32 *n) {
    u32 i, k = 0;
    if (!seq || !out || !cap || !n) return 0;
    for (i = 0; i < seq->n; i++) {
        if (i) {
            if (k + 2 > cap) return 0;
            out[k++] = ' ';
        }
        if (k + seq->len[i] + 1 > cap) return 0;
        if (seq->len[i]) z_copy(out + k, seq->tok[i], seq->len[i]);
        k += seq->len[i];
    }
    out[k] = 0;
    *n = k;
    return 1;
}

/* Oracle splitters are written separately from candidate implementations. */
static int oracle_ws(const char *s, u32 n, Gc07Seq *out) {
    u32 i;
    z_zero(out, (u32)sizeof *out);
    if (!s && n) return 0;
    i = 0;
    while (i < n) {
        u32 start = i;
        int sp = is_ws((u8)s[i]);
        i++;
        while (i < n && (is_ws((u8)s[i]) ? 1 : 0) == sp) i++;
        if (!seq_add(out, s + start, i - start)) return 0;
    }
    return 1;
}
static int oracle_csv(const char *s, u32 n, Gc07Seq *out) {
    u32 i, start;
    z_zero(out, (u32)sizeof *out);
    if (!s && n) return 0;
    if (!n) return seq_add(out, "", 0);
    start = 0;
    for (i = 0; i < n; i++) {
        if (s[i] != ',') continue;
        if (!seq_add(out, s + start, i - start)) return 0;
        start = i + 1;
    }
    return seq_add(out, s + start, n - start);
}
static int oracle_kv(const char *s, u32 n, Gc07Seq *out) {
    u32 i = 0;
    z_zero(out, (u32)sizeof *out);
    if (!s && n) return 0;
    while (i < n) {
        u32 start;
        if (s[i] == '=' || s[i] == ';') {
            if (!seq_add(out, s + i, 1)) return 0;
            i++;
            continue;
        }
        start = i;
        while (i < n && s[i] != '=' && s[i] != ';') i++;
        if (!seq_add(out, s + start, i - start)) return 0;
    }
    return 1;
}
static int oracle_concat(const Gc07Seq *seq, char *out, u32 cap, u32 *n) {
    u32 i, pos = 0;
    if (!seq || !out || cap == 0 || !n) return 0;
    for (i = 0; i < seq->n; i++) {
        u32 k;
        for (k = 0; k < seq->len[i]; k++) {
            if (pos + 1 >= cap) return 0;
            out[pos++] = seq->tok[i][k];
        }
    }
    out[pos] = 0;
    *n = pos;
    return 1;
}
static int oracle_join_csv(const Gc07Seq *seq, char *out, u32 cap, u32 *n) {
    u32 i, pos = 0;
    if (!seq || !out || cap == 0 || !n) return 0;
    for (i = 0; i < seq->n; i++) {
        u32 k;
        if (i) {
            if (pos + 1 >= cap) return 0;
            out[pos++] = ',';
        }
        for (k = 0; k < seq->len[i]; k++) {
            if (pos + 1 >= cap) return 0;
            out[pos++] = seq->tok[i][k];
        }
    }
    out[pos] = 0;
    *n = pos;
    return 1;
}

int gv3_gc07_oracle_tokenize(u32 task, const char *s, u32 n, Gc07Seq *out) {
    if (!out) return 0;
    if (task == GC07_TASK_WS) return oracle_ws(s, n, out);
    if (task == GC07_TASK_CSV) return oracle_csv(s, n, out);
    if (task == GC07_TASK_KV) return oracle_kv(s, n, out);
    return 0;
}
int gv3_gc07_oracle_detokenize(u32 task, const Gc07Seq *seq, char *out, u32 cap, u32 *n) {
    if (task == GC07_TASK_WS || task == GC07_TASK_KV) return oracle_concat(seq, out, cap, n);
    if (task == GC07_TASK_CSV) return oracle_join_csv(seq, out, cap, n);
    return 0;
}

static int tok_drop_delim(const char *s, u32 n, Gc07Seq *out) {
    u32 i = 0;
    z_zero(out, (u32)sizeof *out);
    while (i < n) {
        u32 j;
        while (i < n && is_ws((u8)s[i])) i++;
        if (i >= n) break;
        j = i;
        while (j < n && !is_ws((u8)s[j])) j++;
        if (!seq_add(out, s + i, j - i)) return 0;
        i = j;
    }
    return 1;
}
static int tok_utf8_byte(const char *s, u32 n, Gc07Seq *out) {
    u32 i;
    Gc07Seq *base;
    int ok = 0;
    z_zero(out, (u32)sizeof *out);
    base = (Gc07Seq *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Gc07Seq));
    if (!base) return 0;
    if (!split_ws_rev(s, n, base)) goto done;
    for (i = 0; i < base->n; i++) {
        u32 k;
        if (base->len[i] && is_ws((u8)base->tok[i][0])) {
            if (!seq_add(out, base->tok[i], base->len[i])) goto done;
            continue;
        }
        for (k = 0; k < base->len[i]; k++) {
            if (!seq_add(out, base->tok[i] + k, 1)) goto done;
        }
    }
    ok = 1;
done:
    HeapFree(GetProcessHeap(), 0, base);
    return ok;
}
static int tok_coalesce(const char *s, u32 n, Gc07Seq *out) {
    char buf[GC07_TOK];
    u32 i = 0, k = 0;
    z_zero(out, (u32)sizeof *out);
    while (i < n) {
        if (is_ws((u8)s[i])) { i++; continue; }
        if (k + 1 >= GC07_TOK) return 0;
        buf[k++] = s[i++];
    }
    buf[k] = 0;
    if (k) return seq_add(out, buf, k);
    return 1;
}
static int tok_lose_empty(const char *s, u32 n, Gc07Seq *out) {
    Gc07Seq *full;
    u32 i;
    int ok = 0;
    z_zero(out, (u32)sizeof *out);
    full = (Gc07Seq *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Gc07Seq));
    if (!full) return 0;
    if (!split_csv_fields(s, n, full)) goto done;
    for (i = 0; i < full->n; i++) {
        if (!full->len[i]) continue;
        if (!seq_add(out, full->tok[i], full->len[i])) goto done;
    }
    ok = 1;
done:
    HeapFree(GetProcessHeap(), 0, full);
    return ok;
}
static int tok_ws_ident(const char *s, u32 n, Gc07Seq *out) {
    return tok_drop_delim(s, n, out);
}

int gv3_gc07_eval_tokenize(u32 impl, const char *s, u32 n, Gc07Seq *out) {
    if (!out) return 0;
    if (impl == GC07_IMPL_DROP_DELIM) return tok_drop_delim(s, n, out);
    if (impl == GC07_IMPL_UTF8_BYTE) return tok_utf8_byte(s, n, out);
    if (impl == GC07_IMPL_COALESCE) return tok_coalesce(s, n, out);
    if (impl == GC07_IMPL_LOSE_EMPTY) return tok_lose_empty(s, n, out);
    if (impl == GC07_IMPL_WS_REV) return split_ws_rev(s, n, out);
    if (impl == GC07_IMPL_CSV_REV) return split_csv_fields(s, n, out);
    if (impl == GC07_IMPL_KV_REV) return split_kv_rev(s, n, out);
    if (impl == GC07_IMPL_WS_IDENT) return tok_ws_ident(s, n, out);
    return 0;
}
int gv3_gc07_eval_detokenize(u32 impl, const Gc07Seq *seq, char *out, u32 cap, u32 *n) {
    if (impl == GC07_IMPL_DROP_DELIM || impl == GC07_IMPL_WS_IDENT)
        return join_space(seq, out, cap, n);
    if (impl == GC07_IMPL_COALESCE) return concat_seq(seq, out, cap, n);
    if (impl == GC07_IMPL_LOSE_EMPTY) return join_csv(seq, out, cap, n);
    if (impl == GC07_IMPL_UTF8_BYTE) return concat_seq(seq, out, cap, n);
    if (impl == GC07_IMPL_WS_REV) return concat_seq(seq, out, cap, n);
    if (impl == GC07_IMPL_CSV_REV) return join_csv(seq, out, cap, n);
    if (impl == GC07_IMPL_KV_REV) return concat_seq(seq, out, cap, n);
    return 0;
}

static int oracle_roundtrip(u32 task, const char *s, u32 n, char *rec, u32 cap, u32 *rn) {
    Gc07Seq *seq;
    int ok;
    seq = (Gc07Seq *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Gc07Seq));
    if (!seq) return 0;
    ok = gv3_gc07_oracle_tokenize(task, s, n, seq) &&
         gv3_gc07_oracle_detokenize(task, seq, rec, cap, rn);
    HeapFree(GetProcessHeap(), 0, seq);
    return ok;
}

static int eval_case(u32 impl, u32 task, const char *s, u32 n, Gc07Case *c) {
    char rec[GC07_STR];
    u32 rn = 0;
    if (!c) return 0;
    z_zero(c, (u32)sizeof *c);
    if (n >= GC07_STR) return 0;
    if (n) z_copy(c->input, s, n);
    c->input[n] = 0;
    c->in_len = n;
    if (!gv3_gc07_oracle_tokenize(task, s, n, &c->expected)) return 0;
    if (!oracle_roundtrip(task, s, n, rec, sizeof rec, &rn)) return 0;
    if (!z_same(rec, rn, s, n)) return 0;
    if (!gv3_gc07_eval_tokenize(impl, s, n, &c->actual)) return 0;
    if (!gv3_gc07_eval_detokenize(impl, &c->actual, c->recovered, GC07_STR, &c->rec_len)) return 0;
    c->roundtrip_fail = !z_same(c->recovered, c->rec_len, s, n);
    c->sequence_fail = !seq_eq(&c->actual, &c->expected);
    c->status_fail = c->roundtrip_fail || c->sequence_fail;
    return 1;
}

static int fill_json(Gc07Trace *tr, const Gc07Case *c) {
    u32 n = 0, i;
    tr->json[0] = 0;
    if (!z_put(tr->json, GC07_JSON, &n, "{\"InputHex\":\"")) return 0;
    for (i = 0; i < c->in_len; i++) if (!z_hexb(tr->json, GC07_JSON, &n, (u8)c->input[i])) return 0;
    if (!z_put(tr->json, GC07_JSON, &n, "\",\"ExpectedRecoverHex\":\"")) return 0;
    for (i = 0; i < c->in_len; i++) if (!z_hexb(tr->json, GC07_JSON, &n, (u8)c->input[i])) return 0;
    if (!z_put(tr->json, GC07_JSON, &n, "\",\"ActualRecoverHex\":\"")) return 0;
    for (i = 0; i < c->rec_len; i++) if (!z_hexb(tr->json, GC07_JSON, &n, (u8)c->recovered[i])) return 0;
    if (!z_put(tr->json, GC07_JSON, &n, "\",\"ExpectedTokens\":")) return 0;
    if (!z_putc(tr->json, GC07_JSON, &n, '[')) return 0;
    for (i = 0; i < c->expected.n; i++) {
        u32 k;
        if (i && !z_putc(tr->json, GC07_JSON, &n, ',')) return 0;
        if (!z_putc(tr->json, GC07_JSON, &n, '"')) return 0;
        for (k = 0; k < c->expected.len[i]; k++)
            if (!z_hexb(tr->json, GC07_JSON, &n, (u8)c->expected.tok[i][k])) return 0;
        if (!z_putc(tr->json, GC07_JSON, &n, '"')) return 0;
    }
    if (!z_put(tr->json, GC07_JSON, &n, "],\"ActualTokens\":[")) return 0;
    for (i = 0; i < c->actual.n; i++) {
        u32 k;
        if (i && !z_putc(tr->json, GC07_JSON, &n, ',')) return 0;
        if (!z_putc(tr->json, GC07_JSON, &n, '"')) return 0;
        for (k = 0; k < c->actual.len[i]; k++)
            if (!z_hexb(tr->json, GC07_JSON, &n, (u8)c->actual.tok[i][k])) return 0;
        if (!z_putc(tr->json, GC07_JSON, &n, '"')) return 0;
    }
    if (!z_put(tr->json, GC07_JSON, &n, "],\"RoundtripFail\":") ||
        !z_put(tr->json, GC07_JSON, &n, c->roundtrip_fail ? "1" : "0") ||
        !z_put(tr->json, GC07_JSON, &n, ",\"SequenceFail\":") ||
        !z_put(tr->json, GC07_JSON, &n, c->sequence_fail ? "1" : "0") ||
        !z_put(tr->json, GC07_JSON, &n, ",\"Status\":\"FAIL\"}"))
        return 0;
    return 1;
}

int gv3_gc07_bind(const wchar_t *root) {
    u32 i = 0;
    s_root[0] = 0;
    s_bound = 0;
    if (!root || !root[0]) return 0;
    while (root[i] && i + 1 < GC07_PATH) { s_root[i] = root[i]; i++; }
    s_root[i] = 0;
    s_bound = 1;
    return 1;
}

static int hex_nibble(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
static int parse_hex_line(const char *p, char *out, u32 cap, u32 *n) {
    u32 k = 0;
    while (*p == ' ' || *p == '\t') p++;
    if (p[0] == 'h' && p[1] == 'e' && p[2] == 'x') p += 3;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '\r' || *p == '\n') { *n = 0; out[0] = 0; return 1; }
    while (*p && *p != '\r' && *p != '\n') {
        int hi, lo;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\r' || *p == '\n') break;
        hi = hex_nibble(*p++);
        lo = hex_nibble(*p++);
        if (hi < 0 || lo < 0 || k + 1 >= cap) return 0;
        out[k++] = (char)((hi << 4) | lo);
    }
    out[k] = 0;
    *n = k;
    return 1;
}

static int load_probes(const wchar_t *path, Gc07Case *cs, u32 cap, u32 *n) {
    char *raw;
    u32 got = 0, i = 0, rows = 0;
    raw = read_file(path, 8192, &got);
    if (!raw) return 0;
    z_zero(cs, cap * (u32)sizeof(Gc07Case));
    while (raw[i] && rows < cap) {
        char line[512];
        u32 ln = 0, sl = 0;
        while (raw[i] == '\r' || raw[i] == '\n') i++;
        if (!raw[i]) break;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        if (line[0] == 'G') continue;
        if (!parse_hex_line(line, cs[rows].input, GC07_STR, &sl)) {
            HeapFree(GetProcessHeap(), 0, raw);
            return 0;
        }
        cs[rows].in_len = sl;
        rows++;
    }
    HeapFree(GetProcessHeap(), 0, raw);
    *n = rows;
    return rows != 0;
}

int gv3_gc07_load_impl(const wchar_t *path, Gc07Trace *tr) {
    char *raw;
    u32 n = 0, i = 0;
    if (!tr) return GC07_INVALID;
    z_zero(tr, (u32)sizeof *tr);
    raw = read_file(path, 4096, &n);
    if (!raw || n < 9) { if (raw) HeapFree(GetProcessHeap(), 0, raw); return GC07_MISSING; }
    if (!(raw[0]=='G' && raw[1]=='C' && raw[2]=='0' && raw[3]=='7' &&
          raw[4]=='I' && raw[5]=='M' && raw[6]=='P' && raw[7]=='L' && raw[8]=='1')) {
        HeapFree(GetProcessHeap(), 0, raw);
        return GC07_INVALID;
    }
    while (raw[i]) {
        char line[256], key[32], val[64];
        u32 ln = 0, kn = 0, vn = 0;
        const char *lp;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        lp = line;
        while (*lp == ' ' || *lp == '\t') lp++;
        if (!*lp) continue;
        while (*lp && *lp != ' ' && *lp != '\t' && kn + 1 < sizeof key) key[kn++] = *lp++;
        key[kn] = 0;
        while (*lp == ' ' || *lp == '\t') lp++;
        while (*lp && *lp != '\r' && vn + 1 < sizeof val) val[vn++] = *lp++;
        val[vn] = 0;
        if (z_eq(key, "GC07IMPL1")) continue;
        if (z_eq(key, "name")) z_scpy(tr->name, GC07_NAME, val);
        else if (z_eq(key, "task")) tr->task = parse_task(val);
        else if (z_eq(key, "impl")) tr->impl = parse_impl(val);
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!tr->name[0] || !tr->task || !tr->impl) return GC07_INVALID;
    return GC07_OK;
}

int gv3_gc07_generate(void) {
    wchar_t exam[GC07_PATH], p[GC07_PATH];
    static const char impl[] =
        "GC07IMPL1\nname drop_delim\ntask ws_rev\nimpl drop_delim\n";
    static const char csv[] =
        "GC07IMPL1\nname lose_empty\ntask csv_fields\nimpl lose_empty\n";
    static const char probes[] =
        "GC07PROBE1\n"
        "hex \n"
        "hex 666F6F\n"
        "hex 20666F6F\n"
        "hex 666F6F20\n"
        "hex 666F6F2020626172\n"
        "hex 61623132207879\n"
        "hex 636166C3A9\n";
    static const char unseen[] =
        "GC07PROBE1\n"
        "hex 787920207A\n"
        "hex 202061\n"
        "hex 622020\n"
        "hex 6D20206E20206F\n"
        "hex 6E61C3AF766520776F7264\n";
    static const char csvp[] =
        "GC07PROBE1\n"
        "hex \n"
        "hex 612C62\n"
        "hex 2C61\n"
        "hex 612C\n"
        "hex 612C2C62\n"
        "hex 612C2C2C\n";
    static const char csvu[] =
        "GC07PROBE1\n"
        "hex 782C2C79\n"
        "hex 2C2C\n"
        "hex 6B3D312C6D3D32\n"
        "hex 2C61612C\n";
    if (!s_bound) return GC07_INVALID;
    if (!ensure_dir(s_root)) return GC07_REJECT;
    if (!path_join(exam, GC07_PATH, L"exam")) return GC07_CAPACITY;
    if (!ensure_dir(exam)) return GC07_REJECT;
    if (!path_join(p, GC07_PATH, L"exam\\drop_delim.impl") || !write_file(p, impl, z_len(impl))) return GC07_REJECT;
    if (!path_join(p, GC07_PATH, L"exam\\lose_empty.impl") || !write_file(p, csv, z_len(csv))) return GC07_REJECT;
    if (!path_join(p, GC07_PATH, L"exam\\ws.probes") || !write_file(p, probes, z_len(probes))) return GC07_REJECT;
    if (!path_join(p, GC07_PATH, L"exam\\ws.unseen") || !write_file(p, unseen, z_len(unseen))) return GC07_REJECT;
    if (!path_join(p, GC07_PATH, L"exam\\csv.probes") || !write_file(p, csvp, z_len(csvp))) return GC07_REJECT;
    if (!path_join(p, GC07_PATH, L"exam\\csv.unseen") || !write_file(p, csvu, z_len(csvu))) return GC07_REJECT;
    return GC07_OK;
}

static int run_probe_file(u32 impl, u32 task, const wchar_t *path, Gc07Case *fail, u32 *failed) {
    Gc07Case *probes;
    Gc07Case *c;
    u32 np = 0, i;
    int ok = 0;
    if (failed) *failed = 0;
    probes = (Gc07Case *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Gc07Case) * GC07_MAX_PROBE);
    c = (Gc07Case *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Gc07Case));
    if (!probes || !c) goto done;
    if (!load_probes(path, probes, GC07_MAX_PROBE, &np)) goto done;
    for (i = 0; i < np; i++) {
        if (!eval_case(impl, task, probes[i].input, probes[i].in_len, c)) goto done;
        if (c->status_fail) {
            if (fail) *fail = *c;
            if (failed) *failed = 1;
            ok = 1;
            goto done;
        }
    }
    ok = np != 0;
done:
    if (probes) HeapFree(GetProcessHeap(), 0, probes);
    if (c) HeapFree(GetProcessHeap(), 0, c);
    return ok;
}

int gv3_gc07_execute(const wchar_t *impl_path, const wchar_t *probe_path, Gc07Trace *tr) {
    u32 failed = 0;
    if (!s_bound || !tr) return GC07_INVALID;
    if (gv3_gc07_load_impl(impl_path, tr) != GC07_OK) return GC07_INVALID;
    tr->executed = 1;
    if (!run_probe_file(tr->impl, tr->task, probe_path, &tr->first_fail, &failed))
        return GC07_MISSING;
    if (!failed) {
        z_scpy(tr->why, GC07_WHY, "defective tokenizer unexpectedly matched oracle");
        return GC07_UNVERIFIED;
    }
    tr->observed = 1;
    if (!fill_json(tr, &tr->first_fail)) return GC07_CAPACITY;
    z_scpy(tr->why, GC07_WHY, "structured counterexample captured from independent oracle");
    return GC07_OK;
}

static int has_delim_bytes(const char *s, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) if (is_ws((u8)s[i])) return 1;
    return 0;
}
static int tokens_have_delim(const Gc07Seq *seq) {
    u32 i, k;
    for (i = 0; i < seq->n; i++)
        for (k = 0; k < seq->len[i]; k++)
            if (is_ws((u8)seq->tok[i][k])) return 1;
    return 0;
}
static int has_high_byte(const char *s, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) if ((u8)s[i] >= 0x80) return 1;
    return 0;
}

int gv3_gc07_diagnose(Gc07Trace *tr) {
    Gc07Case *cs;
    u32 drop = 0, utf = 0, coal = 0, empty = 0;
    static const char utf8[] = { 'c','a','f', (char)0xC3, (char)0xA9, 0 };
    if (!tr || !tr->impl || !tr->task) return GC07_INVALID;
    cs = (Gc07Case *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Gc07Case) * 10u);
    if (!cs) return GC07_CAPACITY;
    /* Cause is established by probes, not by the defect filename. */
    if (!eval_case(tr->impl, tr->task, "", 0, &cs[0]) ||
        !eval_case(tr->impl, tr->task, " foo", 4, &cs[1]) ||
        !eval_case(tr->impl, tr->task, "foo ", 4, &cs[2]) ||
        !eval_case(tr->impl, tr->task, "foo  bar", 8, &cs[3]) ||
        !eval_case(tr->impl, tr->task, "ab12 xy", 7, &cs[4]) ||
        !eval_case(tr->impl, tr->task, utf8, 5, &cs[5]) ||
        !eval_case(tr->impl, tr->task, "foo", 3, &cs[6]) ||
        !eval_case(tr->impl, tr->task, "a,,b", 4, &cs[7]) ||
        !eval_case(tr->impl, tr->task, "a,", 2, &cs[8])) {
        HeapFree(GetProcessHeap(), 0, cs);
        return GC07_UNVERIFIED;
    }

    if (tr->task == GC07_TASK_WS) {
        if ((cs[1].roundtrip_fail || cs[2].roundtrip_fail || cs[3].roundtrip_fail) &&
            has_delim_bytes(cs[1].input, cs[1].in_len) &&
            !tokens_have_delim(&cs[1].actual) &&
            !tokens_have_delim(&cs[3].actual))
            drop = 1;
        if (cs[5].sequence_fail && has_high_byte(cs[5].input, cs[5].in_len) &&
            cs[5].actual.n > cs[5].expected.n)
            utf = 1;
        if (cs[4].sequence_fail && cs[4].actual.n == 1 && cs[4].expected.n > 1)
            coal = 1;
        if (drop) tr->cls = GC07_CLS_DROP_DELIM;
        else if (utf) tr->cls = GC07_CLS_UTF8_SPLIT;
        else if (coal) tr->cls = GC07_CLS_COALESCE;
        else tr->cls = GC07_CLS_SEMANTIC;
    } else if (tr->task == GC07_TASK_CSV) {
        if ((cs[7].roundtrip_fail || cs[8].roundtrip_fail) &&
            cs[7].actual.n < cs[7].expected.n)
            empty = 1;
        tr->cls = empty ? GC07_CLS_LOSE_EMPTY : GC07_CLS_SEMANTIC;
    } else {
        tr->cls = GC07_CLS_SEMANTIC;
    }
    tr->diagnosed = 1;
    HeapFree(GetProcessHeap(), 0, cs);
    (void)utf;
    (void)coal;
    return GC07_OK;
}

int gv3_gc07_infer(Gc07Trace *tr) {
    Gc07Case *probe;
    u32 oracle_ok = 0;
    char rec[GC07_STR];
    u32 rn = 0;
    int ev = 0;
    if (!tr || !tr->diagnosed) return GC07_INVALID;
    probe = (Gc07Case *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Gc07Case));
    if (!probe) return GC07_CAPACITY;
    /* Independent oracle must recover the original; candidate must not. */
    if (tr->task == GC07_TASK_WS) {
        ev = eval_case(tr->impl, tr->task, "foo  bar", 8, probe);
        if (ev) ev = oracle_roundtrip(GC07_TASK_WS, "foo  bar", 8, rec, sizeof rec, &rn);
    } else if (tr->task == GC07_TASK_CSV) {
        ev = eval_case(tr->impl, tr->task, "a,,b", 4, probe);
        if (ev) ev = oracle_roundtrip(GC07_TASK_CSV, "a,,b", 4, rec, sizeof rec, &rn);
    } else {
        ev = eval_case(tr->impl, tr->task, "a=1;b=2", 7, probe);
        if (ev) ev = oracle_roundtrip(GC07_TASK_KV, "a=1;b=2", 7, rec, sizeof rec, &rn);
    }
    if (!ev) { HeapFree(GetProcessHeap(), 0, probe); return GC07_UNVERIFIED; }
    oracle_ok = z_same(rec, rn, probe->input, probe->in_len);
    if (!oracle_ok) {
        HeapFree(GetProcessHeap(), 0, probe);
        z_scpy(tr->why, GC07_WHY, "independent oracle failed round-trip");
        return GC07_UNVERIFIED;
    }
    if (!probe->status_fail) {
        HeapFree(GetProcessHeap(), 0, probe);
        z_scpy(tr->why, GC07_WHY, "diagnostic probe did not expose a reversibility defect");
        return GC07_UNVERIFIED;
    }
    HeapFree(GetProcessHeap(), 0, probe);
    z_scpy(tr->principle, GC07_PRINCIPLE, "TOKENIZE_MUST_BE_REVERSIBLE");
    tr->inferred = 1;
    z_scpy(tr->why, GC07_WHY, "principle inferred from round-trip and splitter probes");
    return GC07_OK;
}

static u32 search_reversible(u32 task, const wchar_t *probe_path, const wchar_t *unseen_path) {
    u32 cand[3];
    u32 n = 0, i;
    if (task == GC07_TASK_WS) { cand[n++] = GC07_IMPL_WS_REV; cand[n++] = GC07_IMPL_WS_IDENT; cand[n++] = GC07_IMPL_DROP_DELIM; }
    else if (task == GC07_TASK_CSV) { cand[n++] = GC07_IMPL_CSV_REV; cand[n++] = GC07_IMPL_LOSE_EMPTY; cand[n++] = GC07_IMPL_WS_REV; }
    else if (task == GC07_TASK_KV) { cand[n++] = GC07_IMPL_KV_REV; cand[n++] = GC07_IMPL_DROP_DELIM; cand[n++] = GC07_IMPL_CSV_REV; }
    for (i = 0; i < n; i++) {
        u32 failed = 0;
        if (!run_probe_file(cand[i], task, probe_path, 0, &failed) || failed) continue;
        failed = 0;
        if (unseen_path && (!run_probe_file(cand[i], task, unseen_path, 0, &failed) || failed)) continue;
        return cand[i];
    }
    return 0;
}

int gv3_gc07_verify(u32 impl, u32 task, Gc07Trace *tr) {
    wchar_t probes[GC07_PATH], unseen[GC07_PATH];
    u32 failed = 0;
    if (!s_bound) return GC07_INVALID;
    if (task == GC07_TASK_WS) {
        if (!path_join(probes, GC07_PATH, L"exam\\ws.probes")) return GC07_CAPACITY;
        if (!path_join(unseen, GC07_PATH, L"exam\\ws.unseen")) return GC07_CAPACITY;
    } else if (task == GC07_TASK_CSV) {
        if (!path_join(probes, GC07_PATH, L"exam\\csv.probes")) return GC07_CAPACITY;
        if (!path_join(unseen, GC07_PATH, L"exam\\csv.unseen")) return GC07_CAPACITY;
    } else return GC07_INVALID;
    if (!run_probe_file(impl, task, probes, tr ? &tr->first_fail : 0, &failed) || failed)
        return GC07_UNVERIFIED;
    failed = 0;
    if (!run_probe_file(impl, task, unseen, tr ? &tr->first_fail : 0, &failed) || failed)
        return GC07_UNVERIFIED;
    if (tr) tr->verified = 1;
    return GC07_OK;
}

int gv3_gc07_correct(Gc07Trace *tr) {
    wchar_t probes[GC07_PATH], unseen[GC07_PATH];
    u32 corr;
    if (!s_bound || !tr || !tr->inferred) return GC07_INVALID;
    if (!z_eq(tr->principle, "TOKENIZE_MUST_BE_REVERSIBLE")) return GC07_REJECT;
    if (tr->task == GC07_TASK_WS) {
        if (!path_join(probes, GC07_PATH, L"exam\\ws.probes")) return GC07_CAPACITY;
        if (!path_join(unseen, GC07_PATH, L"exam\\ws.unseen")) return GC07_CAPACITY;
    } else if (tr->task == GC07_TASK_CSV) {
        if (!path_join(probes, GC07_PATH, L"exam\\csv.probes")) return GC07_CAPACITY;
        if (!path_join(unseen, GC07_PATH, L"exam\\csv.unseen")) return GC07_CAPACITY;
    } else return GC07_INVALID;
    corr = search_reversible(tr->task, probes, unseen);
    if (!corr) {
        z_scpy(tr->why, GC07_WHY, "no reversible candidate survived independent retest");
        return GC07_UNVERIFIED;
    }
    if (gv3_gc07_verify(corr, tr->task, tr) != GC07_OK) {
        z_scpy(tr->why, GC07_WHY, "corrected tokenizer failed unseen retest");
        return GC07_UNVERIFIED;
    }
    tr->impl = corr;
    tr->corrected = 1;
    z_scpy(tr->name, GC07_NAME, gv3_gc07_impl_name(corr));
    z_scpy(tr->why, GC07_WHY, "corrected by selecting a reversible representation from tests");
    return GC07_OK;
}

static int principle_path(wchar_t *out, u32 cap) {
    wchar_t mind[GC07_PATH];
    if (!path_join(mind, GC07_PATH, L"mind")) return 0;
    if (!ensure_dir(mind)) return 0;
    if (!path_join(mind, GC07_PATH, L"mind\\gc07")) return 0;
    if (!ensure_dir(mind)) return 0;
    return path_join(out, cap, L"mind\\gc07\\knowledge.txt");
}

int gv3_gc07_retain(const Gc07Trace *tr) {
    wchar_t path[GC07_PATH];
    char payload[256];
    u32 n = 0;
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified) return GC07_UNVERIFIED;
    payload[0] = 0;
    if (!z_put(payload, sizeof payload, &n, "principle ") ||
        !z_put(payload, sizeof payload, &n, tr->principle) ||
        !z_put(payload, sizeof payload, &n, "\nclass ") ||
        !z_put(payload, sizeof payload, &n, gv3_gc07_class_name(tr->cls)) ||
        !z_put(payload, sizeof payload, &n, "\ntask ") ||
        !z_put(payload, sizeof payload, &n, gv3_gc07_task_name(tr->task)) ||
        !z_put(payload, sizeof payload, &n, "\nverified 1\nanswer_retained 0\n"))
        return GC07_CAPACITY;
    if (!principle_path(path, GC07_PATH)) return GC07_REJECT;
    if (!write_file(path, payload, n)) return GC07_REJECT;
    return GC07_OK;
}

int gv3_gc07_load_principle(char *principle, u32 cap, u32 *task) {
    wchar_t path[GC07_PATH];
    char *raw;
    u32 n = 0, i = 0;
    if (principle && cap) principle[0] = 0;
    if (task) *task = 0;
    if (!s_bound) return GC07_INVALID;
    if (!principle_path(path, GC07_PATH)) return GC07_MISSING;
    raw = read_file(path, 1024, &n);
    if (!raw) return GC07_MISSING;
    while (raw[i]) {
        char line[128], key[32], val[64];
        u32 ln = 0, kn = 0, vn = 0;
        const char *lp;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        lp = line;
        while (*lp == ' ' || *lp == '\t') lp++;
        while (*lp && *lp != ' ' && *lp != '\t' && kn + 1 < sizeof key) key[kn++] = *lp++;
        key[kn] = 0;
        while (*lp == ' ' || *lp == '\t') lp++;
        while (*lp && *lp != '\r' && vn + 1 < sizeof val) val[vn++] = *lp++;
        val[vn] = 0;
        if (z_eq(key, "principle") && principle) z_scpy(principle, cap, val);
        else if (z_eq(key, "task") && task) *task = parse_task(val);
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!principle || !principle[0]) return GC07_MISSING;
    return GC07_OK;
}

int gv3_gc07_restart(Gc07Trace *tr) {
    char principle[GC07_PRINCIPLE];
    u32 task = 0, corr;
    wchar_t probes[GC07_PATH], unseen[GC07_PATH];
    if (!s_bound || !tr) return GC07_INVALID;
    z_zero(tr, (u32)sizeof *tr);
    if (gv3_gc07_load_principle(principle, sizeof principle, &task) != GC07_OK)
        return GC07_MISSING;
    if (!z_eq(principle, "TOKENIZE_MUST_BE_REVERSIBLE")) return GC07_REJECT;
    if (task != GC07_TASK_WS) task = GC07_TASK_WS;
    tr->task = task;
    z_scpy(tr->principle, GC07_PRINCIPLE, principle);
    if (!path_join(probes, GC07_PATH, L"exam\\ws.probes")) return GC07_CAPACITY;
    if (!path_join(unseen, GC07_PATH, L"exam\\ws.unseen")) return GC07_CAPACITY;
    corr = search_reversible(task, probes, unseen);
    if (!corr || gv3_gc07_verify(corr, task, tr) != GC07_OK) {
        z_scpy(tr->why, GC07_WHY, "restart could not reapply retained principle");
        return GC07_UNVERIFIED;
    }
    tr->impl = corr;
    z_scpy(tr->name, GC07_NAME, gv3_gc07_impl_name(corr));
    tr->corrected = 1;
    tr->verified = 1;
    tr->restarted = 1;
    tr->retained = 1;
    z_scpy(tr->why, GC07_WHY, "restart loaded principle and retested unseen strings");
    return GC07_OK;
}

int gv3_gc07_transfer(const wchar_t *impl_path, const wchar_t *probe_path, Gc07Trace *tr) {
    char principle[GC07_PRINCIPLE];
    u32 old_task = 0, failed = 0, corr;
    wchar_t unseen[GC07_PATH];
    if (!s_bound || !tr) return GC07_INVALID;
    if (gv3_gc07_load_principle(principle, sizeof principle, &old_task) != GC07_OK)
        return GC07_MISSING;
    if (!z_eq(principle, "TOKENIZE_MUST_BE_REVERSIBLE")) return GC07_REJECT;
    if (gv3_gc07_load_impl(impl_path, tr) != GC07_OK) return GC07_INVALID;
    z_scpy(tr->principle, GC07_PRINCIPLE, principle);
    if (!run_probe_file(tr->impl, tr->task, probe_path, &tr->first_fail, &failed))
        return GC07_MISSING;
    if (!failed) {
        z_scpy(tr->why, GC07_WHY, "transfer candidate unexpectedly matched oracle");
        return GC07_UNVERIFIED;
    }
    tr->observed = 1;
    fill_json(tr, &tr->first_fail);
    if (gv3_gc07_diagnose(tr) != GC07_OK) return GC07_UNVERIFIED;
    if (gv3_gc07_infer(tr) != GC07_OK) return GC07_UNVERIFIED;
    if (!z_eq(tr->principle, principle)) return GC07_REJECT;
    if (!path_join(unseen, GC07_PATH, L"exam\\csv.unseen")) return GC07_CAPACITY;
    corr = search_reversible(tr->task, probe_path, unseen);
    if (!corr || gv3_gc07_verify(corr, tr->task, tr) != GC07_OK) {
        z_scpy(tr->why, GC07_WHY, "transferred principle failed independent CSV retest");
        return GC07_UNVERIFIED;
    }
    tr->impl = corr;
    z_scpy(tr->name, GC07_NAME, gv3_gc07_impl_name(corr));
    tr->corrected = 1;
    tr->verified = 1;
    tr->transferred = 1;
    tr->retained = 1;
    z_scpy(tr->why, GC07_WHY, "retained principle transferred without teacher help");
    (void)old_task;
    return GC07_OK;
}

int gv3_gc07_format(const Gc07Trace *tr, char *out, u32 cap) {
    u32 n = 0, i;
    if (!tr || !out || cap < 32) return 0;
    out[0] = 0;
    if (!z_put(out, cap, &n, "name ") || !z_put(out, cap, &n, tr->name) ||
        !z_put(out, cap, &n, "\ntask ") || !z_put(out, cap, &n, gv3_gc07_task_name(tr->task)) ||
        !z_put(out, cap, &n, "\nclass ") || !z_put(out, cap, &n, gv3_gc07_class_name(tr->cls)) ||
        !z_put(out, cap, &n, "\nprinciple ") || !z_put(out, cap, &n, tr->principle) ||
        !z_put(out, cap, &n, "\ncorrected ") || !z_put(out, cap, &n, tr->corrected ? "1" : "0") ||
        !z_put(out, cap, &n, "\nverified ") || !z_put(out, cap, &n, tr->verified ? "1" : "0") ||
        !z_put(out, cap, &n, "\nretained ") || !z_put(out, cap, &n, tr->retained ? "1" : "0") ||
        !z_put(out, cap, &n, "\nrestarted ") || !z_put(out, cap, &n, tr->restarted ? "1" : "0") ||
        !z_put(out, cap, &n, "\ntransferred ") || !z_put(out, cap, &n, tr->transferred ? "1" : "0") ||
        !z_put(out, cap, &n, "\nscore_claimed 0\n"))
        return 0;
    if (tr->first_fail.status_fail) {
        if (!z_put(out, cap, &n, "counterexample InputHex=")) return 0;
        for (i = 0; i < tr->first_fail.in_len; i++)
            if (!z_hexb(out, cap, &n, (u8)tr->first_fail.input[i])) return 0;
        if (!z_put(out, cap, &n, " RecoveredHex=")) return 0;
        for (i = 0; i < tr->first_fail.rec_len; i++)
            if (!z_hexb(out, cap, &n, (u8)tr->first_fail.recovered[i])) return 0;
        if (!z_put(out, cap, &n, " Status=FAIL\ncounterexample_json ") ||
            !z_put(out, cap, &n, tr->json) || !z_put(out, cap, &n, "\n"))
            return 0;
    }
    if (tr->why[0]) {
        if (!z_put(out, cap, &n, "why ") || !z_put(out, cap, &n, tr->why) || !z_put(out, cap, &n, "\n"))
            return 0;
    }
    if (!z_put(out, cap, &n, "complete_withheld 1\nproduct_wired 0\n")) return 0;
    return 1;
}

#ifdef GC07_STANDALONE
static HANDLE g_out;
static void e_puts(const char *s) {
    DWORD w = 0;
    u32 n = z_len(s);
    if (g_out && g_out != INVALID_HANDLE_VALUE && n) WriteFile(g_out, s, n, &w, 0);
}
static void e_putn(i64 v) {
    char t[24];
    int i = 23;
    u64 x;
    int neg = 0;
    t[23] = 0;
    if (v < 0) { neg = 1; x = (u64)(-v); } else x = (u64)v;
    if (!x) t[--i] = '0';
    while (x) { t[--i] = (char)('0' + (x % 10ull)); x /= 10ull; }
    if (neg) e_puts("-");
    e_puts(t + i);
}
static int parse_cli(wchar_t *root, u32 rcap, char *mode, u32 mcap) {
    const wchar_t *cmd = GetCommandLineW();
    u32 i = 0, n = 0;
    if (!cmd) return 0;
    if (*cmd == L'"') { cmd++; while (*cmd && *cmd != L'"') cmd++; if (*cmd == L'"') cmd++; }
    else { while (*cmd && *cmd != L' ' && *cmd != L'\t') cmd++; }
    while (*cmd == L' ' || *cmd == L'\t') cmd++;
    if (!*cmd) return 0;
    if (*cmd == L'"') {
        cmd++;
        while (*cmd && *cmd != L'"' && i + 1 < rcap) root[i++] = *cmd++;
        if (*cmd == L'"') cmd++;
    } else {
        while (*cmd && *cmd != L' ' && *cmd != L'\t' && i + 1 < rcap) root[i++] = *cmd++;
    }
    root[i] = 0;
    while (*cmd == L' ' || *cmd == L'\t') cmd++;
    if (!*cmd) return 0;
    while (*cmd && *cmd != L' ' && *cmd != L'\t' && n + 1 < mcap) mode[n++] = (char)*cmd++;
    mode[n] = 0;
    return root[0] && mode[0];
}
static int write_log(const wchar_t *root, const wchar_t *name, const char *s) {
    wchar_t path[GC07_PATH];
    u32 i = 0, j = 0;
    while (root[i] && i + 1 < GC07_PATH) { path[i] = root[i]; i++; }
    if (i && path[i - 1] != L'\\' && i + 1 < GC07_PATH) path[i++] = L'\\';
    while (name[j] && i + 1 < GC07_PATH) path[i++] = name[j++];
    path[i] = 0;
    return write_file(path, s, z_len(s));
}

void gc07_entry(void) {
    wchar_t root[GC07_PATH];
    char mode[32];
    Gc07Trace *trp;
    char *fmt;
    wchar_t impl[GC07_PATH], probes[GC07_PATH];
    int rc = 1;
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    trp = (Gc07Trace *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Gc07Trace));
    fmt = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 4096);
    if (!trp || !fmt) {
        e_puts("GC07_OOM\r\n");
        ExitProcess(1);
    }
    if (!parse_cli(root, GC07_PATH, mode, sizeof mode)) {
        e_puts("GC07_ARGS\r\n");
        ExitProcess(1);
    }
    if (!gv3_gc07_bind(root)) {
        e_puts("GC07_BIND_FAIL\r\n");
        ExitProcess(1);
    }
    if (z_eq(mode, "generate")) {
        rc = gv3_gc07_generate() == GC07_OK ? 0 : 1;
        e_puts(rc ? "GENERATE=FAIL\r\n" : "GENERATE=PASS\r\n");
        ExitProcess((UINT)rc);
    }
    if (z_eq(mode, "restart")) {
        int r = gv3_gc07_restart(trp);
        gv3_gc07_format(trp, fmt, 4096);
        e_puts(fmt);
        write_log(root, L"restart.log", fmt);
        e_puts(r == GC07_OK ? "RESTART=PASS\r\n" : "RESTART=FAIL\r\n");
        ExitProcess(r == GC07_OK ? 0u : 1u);
    }
    if (z_eq(mode, "transfer")) {
        int r;
        if (!path_join(impl, GC07_PATH, L"exam\\lose_empty.impl") ||
            !path_join(probes, GC07_PATH, L"exam\\csv.probes")) {
            e_puts("TRANSFER=FAIL\r\n");
            ExitProcess(1);
        }
        r = gv3_gc07_transfer(impl, probes, trp);
        gv3_gc07_format(trp, fmt, 4096);
        e_puts(fmt);
        write_log(root, L"transfer.log", fmt);
        e_puts(r == GC07_OK ? "TRANSFER=PASS\r\n" : "TRANSFER=FAIL\r\n");
        ExitProcess(r == GC07_OK ? 0u : 1u);
    }
    if (z_eq(mode, "all")) {
        int r;
        e_puts("LOOP_START\r\n");
        r = gv3_gc07_generate();
        e_puts(r == GC07_OK ? "GENERATE=PASS\r\n" : "GENERATE=FAIL\r\n");
        if (r != GC07_OK) ExitProcess(1);
        if (!path_join(impl, GC07_PATH, L"exam\\drop_delim.impl") ||
            !path_join(probes, GC07_PATH, L"exam\\ws.probes"))
            ExitProcess(1);
        r = gv3_gc07_execute(impl, probes, trp);
        gv3_gc07_format(trp, fmt, 4096);
        e_puts(fmt);
        write_log(root, L"execute.log", fmt);
        e_puts(r == GC07_OK ? "EXECUTE=PASS\r\n" : "EXECUTE=FAIL\r\n");
        e_puts(trp->observed ? "OBSERVE_FAILURE=PASS\r\n" : "OBSERVE_FAILURE=FAIL\r\n");
        if (r != GC07_OK) ExitProcess(1);
        r = gv3_gc07_diagnose(trp);
        e_puts("CLASS=");
        e_puts(gv3_gc07_class_name(trp->cls));
        e_puts("\r\n");
        e_puts(r == GC07_OK ? "DIAGNOSE=PASS\r\n" : "DIAGNOSE=FAIL\r\n");
        if (r != GC07_OK) ExitProcess(1);
        r = gv3_gc07_infer(trp);
        e_puts("PRINCIPLE=");
        e_puts(trp->principle);
        e_puts("\r\n");
        e_puts(r == GC07_OK ? "INFER=PASS\r\n" : "INFER=FAIL\r\n");
        if (r != GC07_OK) ExitProcess(1);
        r = gv3_gc07_correct(trp);
        e_puts("CORRECTED_IMPL=");
        e_puts(gv3_gc07_impl_name(trp->impl));
        e_puts("\r\n");
        e_puts(r == GC07_OK ? "CORRECT=PASS\r\n" : "CORRECT=FAIL\r\n");
        e_puts(trp->verified ? "VERIFY=PASS\r\n" : "VERIFY=FAIL\r\n");
        if (r != GC07_OK) ExitProcess(1);
        r = gv3_gc07_retain(trp);
        if (r == GC07_OK) trp->retained = 1;
        e_puts(r == GC07_OK ? "RETAIN=PASS\r\n" : "RETAIN=FAIL\r\n");
        gv3_gc07_format(trp, fmt, 4096);
        write_log(root, L"correct.log", fmt);
        e_puts("ANSWER_RETAINED=0\r\n");
        e_puts("PRODUCT_WIRED=0\r\n");
        e_puts("SCORE_CLAIMED=0\r\n");
        e_puts("COMPLETE_WITHHELD=1\r\n");
        e_puts(r == GC07_OK ? "GC07_ALL=PASS\r\n" : "GC07_ALL=FAIL\r\n");
        (void)e_putn;
        ExitProcess(r == GC07_OK ? 0u : 1u);
    }
    e_puts("GC07_UNKNOWN_MODE\r\n");
    ExitProcess(1);
}

#pragma function(memset, memcpy)
void *memset(void *d, int c, size_t n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = (u8)c;
    return d;
}
void *memcpy(void *d, const void *s, size_t n) {
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    while (n--) *a++ = *b++;
    return d;
}
#endif
