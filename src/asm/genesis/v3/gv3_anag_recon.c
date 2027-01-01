/* Anagenesis: reconstruct only retained intelligence required by a query.
   Token matching and GD1 decode follow gv3_undigest / gv3_digest ideas.
   Integrity follows a SHA-256 seal of the retained body.
   Independent verification re-parses the original retained set and does
   not trust reconstruction output as evidence of membership.
   Kernel32 only. No CRT. Not general lossless reconstruction.
*/
#include "gv3_anag_recon.h"

typedef struct {
    u32 h[8];
    u64 total;
    u8 b[64];
} ArSha;

static const u32 AR_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static char s_store[AR_STORE_MAX + 1u];
static u32 s_n;
static u32 s_body_off;
static int s_bound;

static void ar_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 ar_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int ar_eq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i] && a[i] == b[i])
        i++;
    return a[i] == 0 && b[i] == 0;
}

static int ar_starts(const char *s, const char *p)
{
    u32 i = 0;
    if (!s || !p)
        return 0;
    while (p[i]) {
        if (s[i] != p[i])
            return 0;
        i++;
    }
    return 1;
}

static char ar_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int ar_tokch(char c)
{
    c = ar_low(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}

static int ar_has_tok(const char *line, const char *tok)
{
    u32 i, j;
    if (!line || !tok || !tok[0])
        return 0;
    for (i = 0; line[i]; i++) {
        for (j = 0; tok[j] && ar_low(line[i + j]) == ar_low(tok[j]); j++) {
        }
        if (!tok[j] && (i == 0 || !ar_tokch(line[i - 1])) && !ar_tokch(line[i + j]))
            return 1;
    }
    return 0;
}

static int ar_stop(const char *t)
{
    if (!t || !t[0])
        return 1;
    if (ar_eq(t, "what") || ar_eq(t, "is") || ar_eq(t, "the") || ar_eq(t, "a") ||
        ar_eq(t, "an") || ar_eq(t, "of") || ar_eq(t, "and") || ar_eq(t, "or") ||
        ar_eq(t, "to") || ar_eq(t, "for") || ar_eq(t, "on") || ar_eq(t, "in") ||
        ar_eq(t, "how") || ar_eq(t, "many") || ar_eq(t, "does") || ar_eq(t, "do"))
        return 1;
    return 0;
}

static u32 ar_ror(u32 x, u32 n)
{
    return (x >> n) | (x << (32u - n));
}

static void ar_sha_block(ArSha *s, const u8 *p)
{
    u32 w[64], v[8], i, t1, t2;
    for (i = 0; i < 16; i++)
        w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) | ((u32)p[i * 4 + 2] << 8) | (u32)p[i * 4 + 3];
    for (; i < 64; i++)
        w[i] = w[i - 16] + w[i - 7] + (ar_ror(w[i - 15], 7) ^ ar_ror(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
               (ar_ror(w[i - 2], 17) ^ ar_ror(w[i - 2], 19) ^ (w[i - 2] >> 10));
    for (i = 0; i < 8; i++)
        v[i] = s->h[i];
    for (i = 0; i < 64; i++) {
        t1 = v[7] + (ar_ror(v[4], 6) ^ ar_ror(v[4], 11) ^ ar_ror(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + AR_K[i] + w[i];
        t2 = (ar_ror(v[0], 2) ^ ar_ror(v[0], 13) ^ ar_ror(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6];
        v[6] = v[5];
        v[5] = v[4];
        v[4] = v[3] + t1;
        v[3] = v[2];
        v[2] = v[1];
        v[1] = v[0];
        v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++)
        s->h[i] += v[i];
}

static void ar_sha_init(ArSha *s)
{
    s->h[0] = 0x6a09e667u;
    s->h[1] = 0xbb67ae85u;
    s->h[2] = 0x3c6ef372u;
    s->h[3] = 0xa54ff53au;
    s->h[4] = 0x510e527fu;
    s->h[5] = 0x9b05688cu;
    s->h[6] = 0x1f83d9abu;
    s->h[7] = 0x5be0cd19u;
    s->total = 0;
}

static void ar_sha_add(ArSha *s, const void *data, u64 n)
{
    const u8 *p = (const u8 *)data;
    u32 used = (u32)(s->total & 63ull);
    s->total += n;
    while (n) {
        if (!used && n >= 64) {
            ar_sha_block(s, p);
            p += 64;
            n -= 64;
            continue;
        }
        s->b[used++] = *p++;
        n--;
        if (used == 64) {
            ar_sha_block(s, s->b);
            used = 0;
        }
    }
}

static void ar_sha_end(ArSha *s, u8 *out)
{
    u64 bits = s->total * 8ull;
    u8 c = 0x80, t[8];
    u32 i;
    ar_sha_add(s, &c, 1);
    c = 0;
    while ((s->total & 63ull) != 56ull)
        ar_sha_add(s, &c, 1);
    for (i = 0; i < 8; i++)
        t[i] = (u8)(bits >> (56u - 8u * i));
    ar_sha_add(s, t, 8);
    for (i = 0; i < 32; i++)
        out[i] = (u8)(s->h[i / 4] >> (24u - 8u * (i % 4)));
}

static void ar_sha(const void *data, u64 n, u8 *out)
{
    ArSha s;
    ar_sha_init(&s);
    ar_sha_add(&s, data, n);
    ar_sha_end(&s, out);
}

static void ar_hex(const u8 *d, char hex[65])
{
    static const char xd[] = "0123456789abcdef";
    u32 i;
    for (i = 0; i < 32; i++) {
        hex[i * 2] = xd[d[i] >> 4];
        hex[i * 2 + 1] = xd[d[i] & 15];
    }
    hex[64] = 0;
}

static int ar_hex_ok(const char *h)
{
    u32 i;
    if (!h)
        return 0;
    for (i = 0; i < 64; i++) {
        char c = h[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    return h[64] == 0 || h[64] == '\n' || h[64] == '\r';
}

static int ar_put(char *out, u32 cap, u32 *n, const char *s)
{
    if (!out || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    if (cap)
        out[*n] = 0;
    return 1;
}

static int ar_putc(char *out, u32 cap, u32 *n, char c)
{
    if (!out || !n || *n + 1u >= cap)
        return 0;
    out[(*n)++] = c;
    if (cap)
        out[*n] = 0;
    return 1;
}

static int ar_copy_line(const char *src, u32 off, u32 end, char *line, u32 cap)
{
    u32 n = 0;
    if (!src || !line || cap < 2 || off > end)
        return 0;
    while (off < end) {
        if (n + 1u >= cap)
            return 0;
        line[n++] = src[off++];
    }
    line[n] = 0;
    return 1;
}

static int ar_next_line(const char *src, u32 n, u32 *i, char *line, u32 cap)
{
    u32 start;
    if (!src || !i || *i > n)
        return 0;
    if (*i >= n)
        return 0;
    start = *i;
    while (*i < n && src[*i] != '\n')
        (*i)++;
    if (!ar_copy_line(src, start, *i, line, cap))
        return -1;
    if (*i < n && src[*i] == '\n')
        (*i)++;
    {
        u32 L = ar_len(line);
        if (L && line[L - 1] == '\r')
            line[L - 1] = 0;
    }
    return 1;
}

static int ar_retained(const char *line)
{
    return ar_starts(line, "fact ") || ar_starts(line, "rule ") || ar_starts(line, "procedure ") ||
           ar_starts(line, "concept ") || ar_starts(line, "exception ") || ar_starts(line, "unresolved ") ||
           ar_starts(line, "native_only ") || ar_starts(line, "reconstructed ") || ar_starts(line, "digested_");
}

static int ar_count_toks(const char *q, u32 *n)
{
    const char *p = q;
    *n = 0;
    while (p && *p) {
        while (*p && !ar_tokch(*p))
            p++;
        if (!*p)
            break;
        while (*p && ar_tokch(*p))
            p++;
        if (*n == 0xffffffffu)
            return 0;
        (*n)++;
    }
    return 1;
}

static int ar_fill_toks(const char *q, char tok[][AR_TOK_LEN], u32 cap, u32 *n)
{
    const char *p = q;
    u32 k, len;
    *n = 0;
    while (p && *p) {
        while (*p && !ar_tokch(*p))
            p++;
        if (!*p)
            break;
        len = 0;
        while (p[len] && ar_tokch(p[len]))
            len++;
        if (len + 1u > AR_TOK_LEN)
            return -1;
        if (*n >= cap)
            return -1;
        k = 0;
        while (*p && ar_tokch(*p))
            tok[*n][k++] = ar_low(*p++);
        tok[*n][k] = 0;
        (*n)++;
    }
    return 1;
}

static int ar_content_toks(char tok[][AR_TOK_LEN], u32 nt, char out[][AR_TOK_LEN], u32 *n)
{
    u32 i;
    *n = 0;
    for (i = 0; i < nt; i++) {
        if (ar_stop(tok[i]))
            continue;
        if (*n >= AR_TOK_MAX)
            return 0;
        {
            u32 k = 0;
            while (tok[i][k] && k + 1u < AR_TOK_LEN) {
                out[*n][k] = tok[i][k];
                k++;
            }
            out[*n][k] = 0;
        }
        (*n)++;
    }
    return 1;
}

static int ar_line_hit(const char *line, char tok[][AR_TOK_LEN], u32 nt)
{
    u32 i;
    if (!nt)
        return 0;
    for (i = 0; i < nt; i++)
        if (ar_has_tok(line, tok[i]))
            return 1;
    return 0;
}

static int ar_split_bar(char *s, char **t, u32 tmax, u32 *n)
{
    u32 i = 0;
    char *p;
    if (!s || !t || !n || !tmax)
        return 0;
    p = s;
    t[i++] = p;
    while (*p) {
        if (*p == '|') {
            *p++ = 0;
            if (i >= tmax)
                return 0;
            t[i++] = p;
        } else {
            p++;
        }
    }
    *n = i;
    return 1;
}

static int ar_gd1_ok(char **t, u32 tn)
{
    if (tn < 15)
        return 0;
    if (!ar_eq(t[0], "GD1"))
        return 0;
    if (!t[1][0] || !t[2][0] || !t[3][0] || !t[6][0] || !t[7][0])
        return 0;
    if (!ar_hex_ok(t[14]) || ar_len(t[14]) != 64)
        return 0;
    return 1;
}

static int ar_gd1_hit(char **t, u32 tn, char tok[][AR_TOK_LEN], u32 nt)
{
    u32 i;
    if (!ar_gd1_ok(t, tn) || !nt)
        return 0;
    for (i = 0; i < nt; i++) {
        if (ar_has_tok(t[1], tok[i]) || ar_has_tok(t[2], tok[i]) || ar_has_tok(t[3], tok[i]) ||
            ar_has_tok("architecture", tok[i]) || ar_has_tok("family", tok[i]) ||
            ar_has_tok("layers", tok[i]) || ar_has_tok("heads", tok[i]) ||
            ar_has_tok("embedding", tok[i]) || ar_has_tok("context", tok[i]) ||
            ar_has_tok("vocab", tok[i]) || ar_has_tok("tensors", tok[i]) ||
            ar_has_tok("model", tok[i]))
            return 1;
    }
    return 0;
}

static int ar_emit(char *out, u32 cap, u32 *n, const char *s)
{
    if (!ar_put(out, cap, n, s))
        return 0;
    return ar_putc(out, cap, n, '\n');
}

static int ar_emit_gd1(char **t, char *out, u32 cap, u32 *n, u32 *emitted)
{
    const char *keys[5];
    const char *vals[5];
    u32 s;
    char rec[AR_LINE_MAX];
    u32 k;
    keys[0] = "concept model ";
    vals[0] = t[1];
    keys[1] = "concept architecture ";
    vals[1] = t[2];
    keys[2] = "concept family ";
    vals[2] = t[3];
    keys[3] = "concept layers ";
    vals[3] = t[6];
    keys[4] = "concept heads ";
    vals[4] = t[7];
    for (s = 0; s < 5; s++) {
        k = 0;
        rec[0] = 0;
        if (!ar_put(rec, AR_LINE_MAX, &k, keys[s]) || !ar_put(rec, AR_LINE_MAX, &k, vals[s]))
            return 0;
        if (!ar_emit(out, cap, n, rec))
            return 0;
        (*emitted)++;
    }
    return 1;
}

static int ar_parse_header(const char *store, u32 n, u32 *body_off, char digest[65])
{
    char line[AR_LINE_MAX];
    u32 i = 0;
    int rc;
    digest[0] = 0;
    rc = ar_next_line(store, n, &i, line, sizeof line);
    if (rc != 1 || !ar_eq(line, "ANAG1"))
        return AR_CORRUPT;
    rc = ar_next_line(store, n, &i, line, sizeof line);
    if (rc != 1 || !ar_starts(line, "SHA256="))
        return AR_CORRUPT;
    if (ar_len(line) != 71 || !ar_hex_ok(line + 7))
        return AR_CORRUPT;
    {
        u32 k;
        for (k = 0; k < 64; k++)
            digest[k] = line[7 + k];
        digest[64] = 0;
    }
    *body_off = i;
    if (*body_off >= n)
        return AR_CORRUPT;
    return AR_OK;
}

static int ar_check_seal(const char *store, u32 n, u32 body_off, const char *digest)
{
    u8 raw[32];
    char hex[65];
    u32 body_n;
    if (body_off > n)
        return AR_CORRUPT;
    body_n = n - body_off;
    if (!body_n)
        return AR_CORRUPT;
    ar_sha(store + body_off, body_n, raw);
    ar_hex(raw, hex);
    if (!ar_eq(hex, digest))
        return AR_CORRUPT;
    return AR_OK;
}

void gv3_anag_clear(void)
{
    ar_zero(s_store, sizeof s_store);
    s_n = 0;
    s_body_off = 0;
    s_bound = 0;
}

int gv3_anag_bound(void)
{
    return s_bound;
}

u32 gv3_anag_store_bytes(void)
{
    return s_bound ? s_n : 0;
}

const char *gv3_anag_error(int code)
{
    if (code == AR_OK)
        return "ok";
    if (code == AR_INVALID)
        return "invalid";
    if (code == AR_MISSING)
        return "missing store";
    if (code == AR_CORRUPT)
        return "corrupt digest";
    if (code == AR_OVERSIZE)
        return "oversize reconstruction";
    if (code == AR_UNGROUNDED)
        return "query cannot be grounded";
    if (code == AR_MISMATCH)
        return "reconstructed facts do not match retained set";
    return "unknown";
}

static int ar_bind_loaded(u32 n)
{
    char digest[65];
    int rc;
    if (!n)
        return AR_MISSING;
    if (n > AR_STORE_MAX)
        return AR_OVERSIZE;
    s_store[n] = 0;
    s_n = n;
    rc = ar_parse_header(s_store, s_n, &s_body_off, digest);
    if (rc != AR_OK) {
        s_bound = 0;
        return rc;
    }
    rc = ar_check_seal(s_store, s_n, s_body_off, digest);
    if (rc != AR_OK) {
        s_bound = 0;
        return rc;
    }
    s_bound = 1;
    return AR_OK;
}

int gv3_anag_seal(const char *body, u32 n, char *out, u32 cap, u32 *outn)
{
    u8 raw[32];
    char hex[65];
    char sealed[AR_BODY_MAX + 1u];
    u32 i = 0, k, bn = n, sn;
    if (outn)
        *outn = 0;
    if (!body || !out || cap < 80 || !n)
        return AR_INVALID;
    if (n > AR_BODY_MAX)
        return AR_OVERSIZE;
    while (bn && body[bn - 1] == 0)
        bn--;
    if (!bn)
        return AR_INVALID;
    sn = bn;
    for (k = 0; k < bn; k++)
        sealed[k] = body[k];
    if (sealed[sn - 1] != '\n') {
        if (sn + 1u > AR_BODY_MAX)
            return AR_OVERSIZE;
        sealed[sn++] = '\n';
    }
    sealed[sn] = 0;
    ar_sha(sealed, sn, raw);
    ar_hex(raw, hex);
    if (!ar_put(out, cap, &i, "ANAG1\nSHA256=") || !ar_put(out, cap, &i, hex) || !ar_putc(out, cap, &i, '\n'))
        return AR_OVERSIZE;
    for (k = 0; k < sn; k++) {
        if (!ar_putc(out, cap, &i, sealed[k]))
            return AR_OVERSIZE;
    }
    if (outn)
        *outn = i;
    return AR_OK;
}

int gv3_anag_bind_mem(const char *store, u32 n)
{
    u32 i;
    gv3_anag_clear();
    if (!store || !n)
        return AR_MISSING;
    if (n > AR_STORE_MAX)
        return AR_OVERSIZE;
    for (i = 0; i < n; i++)
        s_store[i] = store[i];
    return ar_bind_loaded(n);
}

int gv3_anag_bind_file(const wchar_t *path)
{
    HANDLE h;
    LARGE_INTEGER sz;
    DWORD got = 0;
    u32 n;
    gv3_anag_clear();
    if (!path || !path[0])
        return AR_MISSING;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return AR_MISSING;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) {
        CloseHandle(h);
        return AR_MISSING;
    }
    if ((u64)sz.QuadPart > AR_STORE_MAX) {
        CloseHandle(h);
        return AR_OVERSIZE;
    }
    n = (u32)sz.QuadPart;
    if (!n) {
        CloseHandle(h);
        return AR_MISSING;
    }
    if (!ReadFile(h, s_store, n, &got, 0) || got != n) {
        CloseHandle(h);
        gv3_anag_clear();
        return AR_CORRUPT;
    }
    CloseHandle(h);
    return ar_bind_loaded(n);
}

static int ar_query_toks(const char *query, char raw[][AR_TOK_LEN], char tok[][AR_TOK_LEN], u32 *nt)
{
    u32 nraw = 0;
    int rc;
    *nt = 0;
    if (!query || !query[0])
        return AR_UNGROUNDED;
    if (ar_len(query) > AR_QUERY_MAX)
        return AR_OVERSIZE;
    if (!ar_count_toks(query, &nraw))
        return AR_OVERSIZE;
    if (nraw > AR_TOK_MAX)
        return AR_OVERSIZE;
    rc = ar_fill_toks(query, raw, AR_TOK_MAX, &nraw);
    if (rc < 0)
        return AR_OVERSIZE;
    if (!ar_content_toks(raw, nraw, tok, nt))
        return AR_OVERSIZE;
    if (!*nt)
        return AR_UNGROUNDED;
    return AR_OK;
}

int gv3_anag_recon(const char *query, char *out, u32 cap, u32 *n)
{
    char raw[AR_TOK_MAX][AR_TOK_LEN];
    char tok[AR_TOK_MAX][AR_TOK_LEN];
    char line[AR_LINE_MAX];
    char gd[AR_LINE_MAX];
    char *fields[24];
    u32 nt = 0, i, tn, emitted = 0, used = 0;
    int rc, lr;
    if (n)
        *n = 0;
    if (out && cap)
        out[0] = 0;
    if (!s_bound)
        return AR_MISSING;
    if (!out || cap < 2)
        return AR_INVALID;
    rc = ar_query_toks(query, raw, tok, &nt);
    if (rc != AR_OK)
        return rc;
    i = s_body_off;
    while (i < s_n) {
        lr = ar_next_line(s_store, s_n, &i, line, sizeof line);
        if (lr == -1)
            return AR_OVERSIZE;
        if (lr != 1)
            break;
        if (!line[0] || ar_starts(line, "REC ") || ar_eq(line, "ENDREC") || ar_eq(line, "ANAG1") ||
            ar_starts(line, "SHA256="))
            continue;
        if (ar_starts(line, "GD1|")) {
            u32 k = 0;
            if (ar_len(line) + 1u > AR_LINE_MAX)
                return AR_OVERSIZE;
            while (line[k]) {
                gd[k] = line[k];
                k++;
            }
            gd[k] = 0;
            if (!ar_split_bar(gd, fields, 24, &tn) || !ar_gd1_ok(fields, tn))
                return AR_CORRUPT;
            if (!ar_gd1_hit(fields, tn, tok, nt))
                continue;
            if (!ar_emit_gd1(fields, out, cap, &used, &emitted)) {
                out[0] = 0;
                if (n)
                    *n = 0;
                return AR_OVERSIZE;
            }
            continue;
        }
        if (!ar_retained(line))
            continue;
        if (!ar_line_hit(line, tok, nt))
            continue;
        if (!ar_emit(out, cap, &used, line)) {
            out[0] = 0;
            if (n)
                *n = 0;
            return AR_OVERSIZE;
        }
        emitted++;
    }
    if (!emitted) {
        out[0] = 0;
        return AR_UNGROUNDED;
    }
    if (n)
        *n = used;
    return AR_OK;
}

static int ar_line_in_body(const char *want)
{
    char line[AR_LINE_MAX];
    u32 i = s_body_off;
    int lr;
    while (i < s_n) {
        lr = ar_next_line(s_store, s_n, &i, line, sizeof line);
        if (lr != 1)
            break;
        if (ar_eq(line, want))
            return 1;
    }
    return 0;
}

static int ar_concept_from_gd1(const char *want, char tok[][AR_TOK_LEN], u32 nt)
{
    char line[AR_LINE_MAX];
    char gd[AR_LINE_MAX];
    char rec[AR_LINE_MAX];
    char *fields[24];
    const char *keys[5];
    const char *vals[5];
    u32 i = s_body_off, tn, s, k;
    int lr;
    keys[0] = "concept model ";
    keys[1] = "concept architecture ";
    keys[2] = "concept family ";
    keys[3] = "concept layers ";
    keys[4] = "concept heads ";
    while (i < s_n) {
        lr = ar_next_line(s_store, s_n, &i, line, sizeof line);
        if (lr != 1)
            break;
        if (!ar_starts(line, "GD1|"))
            continue;
        k = 0;
        while (line[k] && k + 1u < AR_LINE_MAX) {
            gd[k] = line[k];
            k++;
        }
        gd[k] = 0;
        if (!ar_split_bar(gd, fields, 24, &tn) || !ar_gd1_ok(fields, tn))
            return 0;
        if (!ar_gd1_hit(fields, tn, tok, nt))
            continue;
        vals[0] = fields[1];
        vals[1] = fields[2];
        vals[2] = fields[3];
        vals[3] = fields[6];
        vals[4] = fields[7];
        for (s = 0; s < 5; s++) {
            k = 0;
            rec[0] = 0;
            if (!ar_put(rec, AR_LINE_MAX, &k, keys[s]) || !ar_put(rec, AR_LINE_MAX, &k, vals[s]))
                return 0;
            if (ar_eq(rec, want))
                return 1;
        }
    }
    return 0;
}

static int ar_grounded_retained(const char *line, char tok[][AR_TOK_LEN], u32 nt)
{
    if (!ar_retained(line))
        return 0;
    if (ar_line_in_body(line) && ar_line_hit(line, tok, nt))
        return 1;
    if (ar_starts(line, "concept ") && ar_concept_from_gd1(line, tok, nt))
        return 1;
    return 0;
}

int gv3_anag_verify(const char *query, const char *recon)
{
    char raw[AR_TOK_MAX][AR_TOK_LEN];
    char tok[AR_TOK_MAX][AR_TOK_LEN];
    char line[AR_LINE_MAX];
    u32 nt = 0, i = 0, n, seen = 0;
    int rc, lr;
    if (!s_bound)
        return AR_MISSING;
    if (!recon || !recon[0])
        return AR_UNGROUNDED;
    rc = ar_query_toks(query, raw, tok, &nt);
    if (rc != AR_OK)
        return rc;
    n = ar_len(recon);
    while (i < n) {
        lr = ar_next_line(recon, n, &i, line, sizeof line);
        if (lr == -1)
            return AR_OVERSIZE;
        if (lr != 1)
            break;
        if (!line[0])
            continue;
        if (!ar_grounded_retained(line, tok, nt))
            return AR_MISMATCH;
        seen++;
    }
    if (!seen)
        return AR_UNGROUNDED;
    return AR_OK;
}

int gv3_anag_ask(const char *query, char *out, u32 cap, u32 *n)
{
    int rc = gv3_anag_recon(query, out, cap, n);
    if (rc != AR_OK)
        return rc;
    rc = gv3_anag_verify(query, out);
    if (rc != AR_OK) {
        if (out && cap)
            out[0] = 0;
        if (n)
            *n = 0;
        return rc;
    }
    return AR_OK;
}
