/* Bounded native document extractor. Kernel32 only, no CRT.
   Reads source files. Reuses SHA-256 from gv3_sha.c, matching digest hashing.
   Does not replace gv3_ingest.c or gv3_digest.c. */
#include "gv3_bd_docs.h"

static void zmem(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void zcopy(void *d, const void *s, u32 n)
{
    u8 *dd = (u8 *)d;
    const u8 *ss = (const u8 *)s;
    while (n--)
        *dd++ = *ss++;
}

static u32 zlen(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int zeq(const char *a, const char *b)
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

static int zstarts(const char *s, const char *p)
{
    if (!s || !p)
        return 0;
    while (*p) {
        if (*s++ != *p++)
            return 0;
    }
    return 1;
}

static int zlc(int c)
{
    return c >= 'A' && c <= 'Z' ? c + 32 : c;
}

static int zhas_i(const char *s, const char *p)
{
    u32 i, j;
    if (!s || !p)
        return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j]; j++) {
            if (zlc((u8)s[i + j]) != zlc((u8)p[j]))
                break;
        }
        if (!p[j])
            return 1;
    }
    return 0;
}

static void zcap(char *d, u32 cap, const char *s)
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

static void hex32(const u8 *digest, char hex[65])
{
    static const char xd[] = "0123456789abcdef";
    u32 i;
    if (!hex)
        return;
    for (i = 0; i < 32; i++) {
        hex[i * 2] = xd[digest[i] >> 4];
        hex[i * 2 + 1] = xd[digest[i] & 15];
    }
    hex[64] = 0;
}

static void sha_hex(const void *p, u32 n, char hex[65])
{
    u8 d[32];
    gv_sha(p, n, d);
    hex32(d, hex);
}

static int fail(Gv3BdDoc *o, int code, const char *msg)
{
    if (o)
        zcap(o->err, BD_DOC_ERR, msg);
    return code;
}

static int wide_utf8(const wchar_t *w, char *o, u32 cap)
{
    int n;
    if (!w || !o || cap < 2)
        return 0;
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, o, (int)cap, 0, 0);
    return n > 0;
}

static int denied_path(const char *path)
{
    const char *base = path;
    const char *p;
    if (!path || !path[0])
        return 1;
    if (zhas_i(path, "frontier_parity") && zhas_i(path, "datasets"))
        return 1;
    if (zhas_i(path, "\\.ssh\\") || zhas_i(path, "/.ssh/") || zhas_i(path, "\\ssh\\") ||
        zhas_i(path, "/ssh/"))
        return 1;
    if (zhas_i(path, "\\windows\\system32\\config\\") || zhas_i(path, "/windows/system32/config/"))
        return 1;
    for (p = path; *p; p++) {
        if (*p == '\\' || *p == '/')
            base = p + 1;
    }
    if (zeq(base, ".env") || zstarts(base, ".env."))
        return 1;
    if (zhas_i(base, "credential") || zhas_i(base, "secret") || zhas_i(base, "password"))
        return 1;
    if (zeq(base, "id_rsa") || zeq(base, "id_ed25519") || zeq(base, "id_ecdsa") ||
        zstarts(base, "id_rsa.") || zstarts(base, "id_ed25519."))
        return 1;
    return 0;
}

static int ext_of(const char *path, char *ext, u32 cap)
{
    const char *base = path, *dot = 0, *p;
    u32 i = 0;
    if (!path || !ext || cap < 2)
        return 0;
    ext[0] = 0;
    for (p = path; *p; p++) {
        if (*p == '\\' || *p == '/')
            base = p + 1;
    }
    for (p = base; *p; p++) {
        if (*p == '.')
            dot = p + 1;
    }
    if (!dot || !*dot)
        return 0;
    while (dot[i] && i + 1u < cap) {
        ext[i] = (char)zlc((u8)dot[i]);
        i++;
    }
    ext[i] = 0;
    return 1;
}

static u32 fmt_from_ext(const char *ext)
{
    if (!ext || !ext[0])
        return BD_DOC_FMT_NONE;
    if (zeq(ext, "txt") || zeq(ext, "text") || zeq(ext, "log"))
        return BD_DOC_FMT_TEXT;
    if (zeq(ext, "md") || zeq(ext, "markdown") || zeq(ext, "mdown"))
        return BD_DOC_FMT_MARKDOWN;
    if (zeq(ext, "pdf"))
        return BD_DOC_FMT_PDF;
    if (zeq(ext, "csv"))
        return BD_DOC_FMT_CSV;
    if (zeq(ext, "tsv"))
        return BD_DOC_FMT_TSV;
    if (zeq(ext, "json"))
        return BD_DOC_FMT_JSON;
    if (zeq(ext, "jsonl") || zeq(ext, "ndjson"))
        return BD_DOC_FMT_JSONL;
    if (zeq(ext, "xml"))
        return BD_DOC_FMT_XML;
    if (zeq(ext, "html") || zeq(ext, "htm"))
        return BD_DOC_FMT_HTML;
    return BD_DOC_FMT_NONE;
}

const char *gv3_bd_docs_fmt_name(u32 fmt)
{
    switch (fmt) {
    case BD_DOC_FMT_TEXT:
        return "text";
    case BD_DOC_FMT_MARKDOWN:
        return "markdown";
    case BD_DOC_FMT_PDF:
        return "pdf";
    case BD_DOC_FMT_CSV:
        return "csv";
    case BD_DOC_FMT_TSV:
        return "tsv";
    case BD_DOC_FMT_JSON:
        return "json";
    case BD_DOC_FMT_JSONL:
        return "jsonl";
    case BD_DOC_FMT_XML:
        return "xml";
    case BD_DOC_FMT_HTML:
        return "html";
    default:
        return "none";
    }
}

static int utf8_ok(const u8 *p, u32 n)
{
    u32 i = 0;
    while (i < n) {
        u8 c = p[i];
        if (c < 0x80u) {
            i++;
            continue;
        }
        if ((c & 0xE0u) == 0xC0u) {
            if (i + 1u >= n || (p[i + 1] & 0xC0u) != 0x80u || c < 0xC2u)
                return 0;
            i += 2;
            continue;
        }
        if ((c & 0xF0u) == 0xE0u) {
            if (i + 2u >= n || (p[i + 1] & 0xC0u) != 0x80u || (p[i + 2] & 0xC0u) != 0x80u)
                return 0;
            if (c == 0xE0u && p[i + 1] < 0xA0u)
                return 0;
            if (c == 0xEDu && p[i + 1] >= 0xA0u)
                return 0;
            i += 3;
            continue;
        }
        if ((c & 0xF8u) == 0xF0u) {
            if (i + 3u >= n || (p[i + 1] & 0xC0u) != 0x80u || (p[i + 2] & 0xC0u) != 0x80u ||
                (p[i + 3] & 0xC0u) != 0x80u)
                return 0;
            if (c == 0xF0u && p[i + 1] < 0x90u)
                return 0;
            if (c > 0xF4u || (c == 0xF4u && p[i + 1] >= 0x90u))
                return 0;
            i += 4;
            continue;
        }
        return 0;
    }
    return 1;
}

static int has_nul(const u8 *p, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++) {
        if (!p[i])
            return 1;
    }
    return 0;
}

static int sniff_magic(const u8 *p, u32 n)
{
    if (n >= 4 && p[0] == '%' && p[1] == 'P' && p[2] == 'D' && p[3] == 'F')
        return BD_DOC_FMT_PDF;
    if (n >= 4 && p[0] == 'G' && p[1] == 'G' && p[2] == 'U' && p[3] == 'F')
        return -1;
    if (n >= 2 && p[0] == 'P' && p[1] == 'K')
        return -1;
    if (n >= 2 && p[0] == 'M' && p[1] == 'Z')
        return -1;
    if (n >= 4 && p[0] == 0xD0 && p[1] == 0xCF && p[2] == 0x11 && p[3] == 0xE0)
        return -1;
    if (n >= 4 && p[0] == 0x7F && p[1] == 'E' && p[2] == 'L' && p[3] == 'F')
        return -1;
    return 0;
}

typedef struct {
    char *t;
    u32 n, cap, lines, truncated;
} Out;

static int o_put(Out *o, char c)
{
    if (o->n + 1u >= o->cap)
        return 0;
    o->t[o->n++] = c;
    o->t[o->n] = 0;
    if (c == '\n')
        o->lines++;
    return 1;
}

static int o_puts(Out *o, const char *s)
{
    while (s && *s) {
        if (!o_put(o, *s++))
            return 0;
    }
    return 1;
}

static int o_need_nl(Out *o)
{
    if (!o->n)
        return 1;
    if (o->t[o->n - 1] == '\n')
        return 1;
    return o_put(o, '\n');
}

static void finish_title(Gv3BdDoc *doc, const char *text)
{
    u32 i = 0, j = 0;
    if (!doc)
        return;
    doc->title[0] = 0;
    if (!text)
        return;
    while (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' || text[i] == '\n')
        i++;
    while (text[i] && text[i] != '\n' && text[i] != '\r' && j + 1u < BD_DOC_TITLE)
        doc->title[j++] = text[i++];
    doc->title[j] = 0;
}

static int decode_text(const u8 *in, u32 n, char *tmp, u32 cap, u32 *outn)
{
    u32 i = 0, o = 0;
    if (n >= 3 && in[0] == 0xEF && in[1] == 0xBB && in[2] == 0xBF)
        i = 3;
    if (n >= 2 && in[0] == 0xFF && in[1] == 0xFE) {
        i = 2;
        while (i + 1u < n) {
            u32 cp = (u32)in[i] | ((u32)in[i + 1] << 8);
            i += 2;
            if (cp == 0)
                return 0;
            if (cp < 0x80u) {
                if (o + 1u >= cap)
                    return 0;
                tmp[o++] = (char)cp;
            } else if (cp < 0x800u) {
                if (o + 2u >= cap)
                    return 0;
                tmp[o++] = (char)(0xC0u | (cp >> 6));
                tmp[o++] = (char)(0x80u | (cp & 0x3Fu));
            } else {
                if (o + 3u >= cap)
                    return 0;
                tmp[o++] = (char)(0xE0u | (cp >> 12));
                tmp[o++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                tmp[o++] = (char)(0x80u | (cp & 0x3Fu));
            }
        }
        tmp[o] = 0;
        *outn = o;
        return 1;
    }
    if (n >= 2 && in[0] == 0xFE && in[1] == 0xFF)
        return 0;
    if (has_nul(in, n) || !utf8_ok(in + i, n - i))
        return 0;
    if (n - i + 1u > cap)
        return 0;
    zcopy(tmp, in + i, n - i);
    tmp[n - i] = 0;
    *outn = n - i;
    return 1;
}

static int extract_plain(const char *s, u32 n, Out *o)
{
    u32 i, col = 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (c == '\r')
            continue;
        if (c == '\n') {
            if (!o_put(o, '\n'))
                return 0;
            col = 0;
            continue;
        }
        if (col >= BD_DOC_LINE_MAX) {
            o->truncated = 1;
            continue;
        }
        if (!o_put(o, c))
            return 0;
        col++;
    }
    if (o->n && o->t[o->n - 1] != '\n') {
        if (!o_put(o, '\n'))
            return 0;
    }
    return 1;
}

static int extract_markdown(const char *s, u32 n, Out *o)
{
    u32 i = 0;
    int fence = 0;
    while (i < n) {
        u32 line = i, e = i, k;
        while (e < n && s[e] != '\n')
            e++;
        k = line;
        while (k < e && (s[k] == ' ' || s[k] == '\t'))
            k++;
        if (k + 2u < e + 1u && s[k] == '`' && s[k + 1] == '`' && s[k + 2] == '`') {
            fence = !fence;
            i = e < n ? e + 1u : e;
            continue;
        }
        if (!fence) {
            while (k < e && s[k] == '#')
                k++;
            if (k > line && k < e && s[k] == ' ')
                k++;
            else
                k = line;
        } else {
            k = line;
        }
        while (k < e) {
            char c = s[k];
            if (!fence && c == '!' && k + 1u < e && s[k + 1] == '[') {
                u32 t = k + 2u;
                while (t < e && s[t] != ']')
                    t++;
                if (t < e && t + 1u < e && s[t + 1] == '(') {
                    u32 u = t + 2u;
                    while (k + 2u < t) {
                        if (!o_put(o, s[k + 2u]))
                            return 0;
                        k++;
                    }
                    while (u < e && s[u] != ')')
                        u++;
                    k = u < e ? u + 1u : e;
                    continue;
                }
            }
            if (!fence && c == '[') {
                u32 t = k + 1u;
                while (t < e && s[t] != ']')
                    t++;
                if (t < e && t + 1u < e && s[t + 1] == '(') {
                    u32 u = t + 2u;
                    k++;
                    while (k < t) {
                        if (!o_put(o, s[k++]))
                            return 0;
                    }
                    while (u < e && s[u] != ')')
                        u++;
                    k = u < e ? u + 1u : e;
                    continue;
                }
            }
            if (!fence && (c == '*' || c == '_' || c == '`')) {
                k++;
                continue;
            }
            if (c != '\r') {
                if (!o_put(o, c))
                    return 0;
            }
            k++;
        }
        if (!o_put(o, '\n'))
            return 0;
        i = e < n ? e + 1u : e;
    }
    return 1;
}

static int extract_csv(const char *s, u32 n, char sep, Out *o, u32 *records, u32 *fields)
{
    u32 i = 0, rec = 0, cols = 0, maxf = 0, colchars = 0;
    int quoted = 0, row_on = 0;
    while (i < n) {
        char c = s[i];
        if (!quoted) {
            if (c == '"') {
                quoted = 1;
                row_on = 1;
                i++;
                continue;
            }
            if (c == sep) {
                if (!o_put(o, '\t'))
                    return 0;
                cols++;
                colchars = 0;
                row_on = 1;
                i++;
                continue;
            }
            if (c == '\n' || c == '\r') {
                if (c == '\r' && i + 1u < n && s[i + 1] == '\n')
                    i++;
                if (row_on || cols) {
                    cols++;
                    if (cols > maxf)
                        maxf = cols;
                    rec++;
                    if (rec > BD_DOC_REC_MAX)
                        return -2;
                    if (!o_put(o, '\n'))
                        return 0;
                }
                cols = 0;
                colchars = 0;
                row_on = 0;
                i++;
                continue;
            }
            row_on = 1;
            if (colchars < BD_DOC_LINE_MAX) {
                if (!o_put(o, c))
                    return 0;
                colchars++;
            } else
                o->truncated = 1;
            i++;
            continue;
        }
        if (c == '"') {
            if (i + 1u < n && s[i + 1] == '"') {
                if (!o_put(o, '"'))
                    return 0;
                i += 2;
                continue;
            }
            quoted = 0;
            i++;
            continue;
        }
        if (c != '\r') {
            if (!o_put(o, c == '\n' ? ' ' : c))
                return 0;
        }
        i++;
    }
    if (quoted)
        return 0;
    if (row_on || cols) {
        cols++;
        if (cols > maxf)
            maxf = cols;
        rec++;
        if (rec > BD_DOC_REC_MAX)
            return -2;
        if (!o_put(o, '\n'))
            return 0;
    }
    if (maxf > BD_DOC_FIELD_MAX)
        return -2;
    *records = rec;
    *fields = maxf;
    return 1;
}

typedef struct {
    const char *s;
    u32 n, i, depth;
    Out *o;
    u32 records;
    char key[96];
} Js;

static void js_ws(Js *j)
{
    while (j->i < j->n) {
        char c = j->s[j->i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            j->i++;
        else
            break;
    }
}

static int js_hex(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int js_put_cp(Out *o, u32 cp)
{
    if (cp < 0x80u)
        return o_put(o, (char)cp);
    if (cp < 0x800u)
        return o_put(o, (char)(0xC0u | (cp >> 6))) && o_put(o, (char)(0x80u | (cp & 0x3Fu)));
    return o_put(o, (char)(0xE0u | (cp >> 12))) &&
           o_put(o, (char)(0x80u | ((cp >> 6) & 0x3Fu))) &&
           o_put(o, (char)(0x80u | (cp & 0x3Fu)));
}

static int js_string(Js *j, char *out, u32 cap, int emit)
{
    u32 n = 0;
    if (j->i >= j->n || j->s[j->i] != '"')
        return 0;
    j->i++;
    while (j->i < j->n) {
        char c = j->s[j->i++];
        u32 cp;
        int h1, h2, h3, h4;
        if (c == '"') {
            if (out && cap)
                out[n < cap ? n : cap - 1u] = 0;
            return 1;
        }
        if ((u8)c < 0x20u)
            return 0;
        if (c == '\\') {
            if (j->i >= j->n)
                return 0;
            c = j->s[j->i++];
            if (c == '"' || c == '\\' || c == '/')
                ;
            else if (c == 'b')
                c = '\b';
            else if (c == 'f')
                c = '\f';
            else if (c == 'n')
                c = '\n';
            else if (c == 'r')
                c = '\r';
            else if (c == 't')
                c = '\t';
            else if (c == 'u') {
                if (j->i + 4u > j->n)
                    return 0;
                h1 = js_hex(j->s[j->i]);
                h2 = js_hex(j->s[j->i + 1]);
                h3 = js_hex(j->s[j->i + 2]);
                h4 = js_hex(j->s[j->i + 3]);
                if (h1 < 0 || h2 < 0 || h3 < 0 || h4 < 0)
                    return 0;
                j->i += 4;
                cp = ((u32)h1 << 12) | ((u32)h2 << 8) | ((u32)h3 << 4) | (u32)h4;
                if (out && n + 1u < cap)
                    out[n++] = '?';
                if (emit && !js_put_cp(j->o, cp))
                    return 0;
                continue;
            } else
                return 0;
        }
        if (out && n + 1u < cap)
            out[n++] = c;
        if (emit && !o_put(j->o, c))
            return 0;
    }
    return 0;
}

static int js_value(Js *j);

static int js_emit_pair(Js *j, const char *val)
{
    if (j->key[0]) {
        if (!o_puts(j->o, j->key) || !o_put(j->o, '='))
            return 0;
    }
    if (!o_puts(j->o, val) || !o_put(j->o, '\n'))
        return 0;
    j->records++;
    return j->records <= BD_DOC_REC_MAX;
}

static int js_object(Js *j)
{
    char saved[96];
    if (j->depth >= BD_DOC_JSON_DEPTH)
        return -2;
    j->depth++;
    j->i++;
    js_ws(j);
    if (j->i < j->n && j->s[j->i] == '}') {
        j->i++;
        j->depth--;
        return 1;
    }
    for (;;) {
        js_ws(j);
        zcopy(saved, j->key, 96);
        if (!js_string(j, j->key, sizeof j->key, 0))
            return 0;
        if (saved[0] && j->key[0]) {
            char joined[96];
            u32 a = zlen(saved), b = zlen(j->key);
            if (a + 1u + b >= 96)
                return -2;
            zcopy(joined, saved, a);
            joined[a] = '.';
            zcopy(joined + a + 1u, j->key, b + 1u);
            zcopy(j->key, joined, 96);
        } else if (saved[0])
            zcopy(j->key, saved, 96);
        js_ws(j);
        if (j->i >= j->n || j->s[j->i] != ':')
            return 0;
        j->i++;
        {
            int vr = js_value(j);
            if (vr != 1)
                return vr;
        }
        zcopy(j->key, saved, 96);
        js_ws(j);
        if (j->i < j->n && j->s[j->i] == ',') {
            j->i++;
            continue;
        }
        if (j->i < j->n && j->s[j->i] == '}') {
            j->i++;
            j->depth--;
            return 1;
        }
        return 0;
    }
}

static int js_array(Js *j)
{
    if (j->depth >= BD_DOC_JSON_DEPTH)
        return -2;
    j->depth++;
    j->i++;
    js_ws(j);
    if (j->i < j->n && j->s[j->i] == ']') {
        j->i++;
        j->depth--;
        return 1;
    }
    for (;;) {
        int rc;
        js_ws(j);
        rc = js_value(j);
        if (rc != 1)
            return rc;
        js_ws(j);
        if (j->i < j->n && j->s[j->i] == ',') {
            j->i++;
            continue;
        }
        if (j->i < j->n && j->s[j->i] == ']') {
            j->i++;
            j->depth--;
            return 1;
        }
        return 0;
    }
}

static int js_value(Js *j)
{
    char buf[128];
    u32 n = 0;
    js_ws(j);
    if (j->i >= j->n)
        return 0;
    if (j->s[j->i] == '{')
        return js_object(j);
    if (j->s[j->i] == '[')
        return js_array(j);
    if (j->s[j->i] == '"') {
        if (j->key[0]) {
            if (!o_puts(j->o, j->key) || !o_put(j->o, '='))
                return -2;
        }
        if (!js_string(j, 0, 0, 1) || !o_put(j->o, '\n'))
            return 0;
        j->records++;
        return j->records <= BD_DOC_REC_MAX ? 1 : -2;
    }
    if (zstarts(j->s + j->i, "true") && (j->i + 4u == j->n || !((j->s[j->i + 4] >= 'a' && j->s[j->i + 4] <= 'z')))) {
        j->i += 4;
        return js_emit_pair(j, "true") ? 1 : -2;
    }
    if (zstarts(j->s + j->i, "false") && (j->i + 5u == j->n || !((j->s[j->i + 5] >= 'a' && j->s[j->i + 5] <= 'z')))) {
        j->i += 5;
        return js_emit_pair(j, "false") ? 1 : -2;
    }
    if (zstarts(j->s + j->i, "null") && (j->i + 4u == j->n || !((j->s[j->i + 4] >= 'a' && j->s[j->i + 4] <= 'z')))) {
        j->i += 4;
        return js_emit_pair(j, "null") ? 1 : -2;
    }
    if (j->s[j->i] == '-' || (j->s[j->i] >= '0' && j->s[j->i] <= '9')) {
        if (j->s[j->i] == '-')
            buf[n++] = j->s[j->i++];
        if (j->i >= j->n || j->s[j->i] < '0' || j->s[j->i] > '9')
            return 0;
        while (j->i < j->n && j->s[j->i] >= '0' && j->s[j->i] <= '9') {
            if (n + 1u >= sizeof buf)
                return -2;
            buf[n++] = j->s[j->i++];
        }
        if (j->i < j->n && j->s[j->i] == '.') {
            buf[n++] = j->s[j->i++];
            if (j->i >= j->n || j->s[j->i] < '0' || j->s[j->i] > '9')
                return 0;
            while (j->i < j->n && j->s[j->i] >= '0' && j->s[j->i] <= '9') {
                if (n + 1u >= sizeof buf)
                    return -2;
                buf[n++] = j->s[j->i++];
            }
        }
        if (j->i < j->n && (j->s[j->i] == 'e' || j->s[j->i] == 'E')) {
            buf[n++] = j->s[j->i++];
            if (j->i < j->n && (j->s[j->i] == '+' || j->s[j->i] == '-'))
                buf[n++] = j->s[j->i++];
            if (j->i >= j->n || j->s[j->i] < '0' || j->s[j->i] > '9')
                return 0;
            while (j->i < j->n && j->s[j->i] >= '0' && j->s[j->i] <= '9') {
                if (n + 1u >= sizeof buf)
                    return -2;
                buf[n++] = j->s[j->i++];
            }
        }
        buf[n] = 0;
        return js_emit_pair(j, buf) ? 1 : -2;
    }
    return 0;
}

static int extract_json(const char *s, u32 n, Out *o, u32 *records)
{
    Js j;
    int rc;
    zmem(&j, sizeof j);
    j.s = s;
    j.n = n;
    j.o = o;
    rc = js_value(&j);
    if (rc != 1)
        return rc;
    js_ws(&j);
    if (j.i != j.n)
        return 0;
    *records = j.records;
    return 1;
}

static int extract_jsonl(const char *s, u32 n, Out *o, u32 *records)
{
    u32 i = 0, rec = 0;
    while (i < n) {
        u32 e = i;
        int rc;
        while (e < n && s[e] != '\n')
            e++;
        if (e > i && !(e == i + 1u && s[i] == '\r')) {
            u32 len = e - i;
            if (len && s[i + len - 1u] == '\r')
                len--;
            if (len) {
                rc = extract_json(s + i, len, o, records);
                if (rc != 1)
                    return rc;
                rec++;
                if (rec > BD_DOC_REC_MAX)
                    return -2;
            }
        }
        i = e < n ? e + 1u : e;
    }
    *records = rec;
    return rec ? 1 : 0;
}

static int xml_entity(const char *s, u32 n, u32 *i, Out *o)
{
    u32 k = *i;
    if (k >= n || s[k] != '&')
        return 0;
    if (k + 4u <= n && zstarts(s + k, "&lt;")) {
        *i = k + 4u;
        return o_put(o, '<');
    }
    if (k + 4u <= n && zstarts(s + k, "&gt;")) {
        *i = k + 4u;
        return o_put(o, '>');
    }
    if (k + 5u <= n && zstarts(s + k, "&amp;")) {
        *i = k + 5u;
        return o_put(o, '&');
    }
    if (k + 6u <= n && zstarts(s + k, "&quot;")) {
        *i = k + 6u;
        return o_put(o, '"');
    }
    if (k + 6u <= n && zstarts(s + k, "&apos;")) {
        *i = k + 6u;
        return o_put(o, '\'');
    }
    return o_put(o, s[(*i)++]);
}

static int tag_eq_i(const char *s, u32 n, const char *name)
{
    u32 i = 0;
    while (name[i]) {
        if (i >= n || zlc((u8)s[i]) != zlc((u8)name[i]))
            return 0;
        i++;
    }
    return i == n || s[i] == ' ' || s[i] == '\t' || s[i] == '/' || s[i] == '>';
}

static int extract_markup(const char *s, u32 n, int html, Out *o)
{
    u32 i = 0;
    int skip = 0;
    while (i < n) {
        if (s[i] == '<') {
            u32 e = i + 1u, ns, closing = 0;
            if (e < n && s[e] == '!') {
                if (e + 2u < n && s[e + 1] == '-' && s[e + 2] == '-') {
                    i = e + 3u;
                    while (i + 2u < n && !(s[i] == '-' && s[i + 1] == '-' && s[i + 2] == '>'))
                        i++;
                    i = i + 2u < n ? i + 3u : n;
                    continue;
                }
            }
            if (e < n && s[e] == '/') {
                closing = 1;
                e++;
            }
            ns = e;
            while (e < n && s[e] != '>' )
                e++;
            if (html) {
                u32 tn = e > ns ? e - ns : 0;
                if (tag_eq_i(s + ns, tn, "script") || tag_eq_i(s + ns, tn, "style"))
                    skip = closing ? 0 : 1;
            }
            if (e < n && (s[ns] == 'p' || s[ns] == 'P' || s[ns] == 'b' || s[ns] == 'B' ||
                          s[ns] == 'h' || s[ns] == 'H' || tag_eq_i(s + ns, e - ns, "div") ||
                          tag_eq_i(s + ns, e - ns, "tr") || tag_eq_i(s + ns, e - ns, "li") ||
                          tag_eq_i(s + ns, e - ns, "br")))
                o_need_nl(o);
            i = e < n ? e + 1u : n;
            continue;
        }
        if (skip) {
            i++;
            continue;
        }
        if (s[i] == '&') {
            if (!xml_entity(s, n, &i, o))
                return 0;
            continue;
        }
        if (s[i] != '\r') {
            if (s[i] == '\n') {
                if (!o_need_nl(o))
                    return 0;
            } else if (!o_put(o, s[i]))
                return 0;
        }
        i++;
    }
    if (o->n && o->t[o->n - 1] != '\n') {
        if (!o_put(o, '\n'))
            return 0;
    }
    return 1;
}

/* Native zlib inflate, same algorithm as gv3_media.c, local because that
   inflater is static to the media unit. */
static u32 rd32be(const u8 *p)
{
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}

static u32 adler32(const u8 *p, u32 n)
{
    u32 a = 1, b = 0, i;
    for (i = 0; i < n; i++) {
        a += p[i];
        if (a >= 65521u)
            a -= 65521u;
        b += a;
        if (b >= 65521u)
            b %= 65521u;
    }
    return (b << 16) | a;
}

typedef struct {
    const u8 *p;
    u32 n, i, bit, acc;
} Bits;
typedef struct {
    unsigned short count[16], symbol[288];
} Huff;

static int bget(Bits *b, u32 k, u32 *out)
{
    u32 v = 0, i;
    for (i = 0; i < k; i++) {
        if (b->bit == 0) {
            if (b->i >= b->n)
                return 0;
            b->acc = b->p[b->i++];
            b->bit = 8;
        }
        v |= (u32)(b->acc & 1) << i;
        b->acc >>= 1;
        b->bit--;
    }
    *out = v;
    return 1;
}

static void balign(Bits *b)
{
    b->bit = 0;
}

static int huff_build(Huff *h, const u8 *len, u32 n)
{
    u32 offs[16], i, left = 1;
    zmem(h, sizeof *h);
    for (i = 0; i < n; i++) {
        if (len[i] > 15)
            return 0;
        if (len[i])
            h->count[len[i]]++;
    }
    for (i = 1; i < 16; i++) {
        left = (left << 1) - h->count[i];
        if ((int)left < 0)
            return 0;
    }
    offs[1] = 0;
    for (i = 1; i < 15; i++)
        offs[i + 1] = offs[i] + h->count[i];
    for (i = 0; i < n; i++) {
        if (len[i]) {
            u32 at = offs[len[i]]++;
            if (at >= 288)
                return 0;
            h->symbol[at] = (unsigned short)i;
        }
    }
    return 1;
}

static int huff_decode(Bits *b, const Huff *h, u32 *sym)
{
    u32 code = 0, first = 0, index = 0, len, got;
    for (len = 1; len < 16; len++) {
        if (!bget(b, 1, &got))
            return 0;
        code |= got;
        if (code < first + h->count[len]) {
            *sym = h->symbol[index + (code - first)];
            return 1;
        }
        index += h->count[len];
        first = (first + h->count[len]) << 1;
        code <<= 1;
    }
    return 0;
}

static const unsigned short LENB[29] = { 3,  4,  5,  6,  7,  8,  9,  10, 11, 13, 15, 17, 19, 23, 27,
                                         31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const u8 LENX[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const unsigned short DISTB[30] = { 1,   2,   3,   4,   5,   7,    9,    13,   17,   25,
                                          33,  49,  65,  97,  129, 193,  257,  385,  513,  769,
                                          1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const u8 DISTX[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

static int inflate_block(Bits *b, const Huff *lh, const Huff *dh, u8 *out, u32 cap, u32 *on)
{
    for (;;) {
        u32 sym, extra, len, dist, i;
        if (!huff_decode(b, lh, &sym))
            return 0;
        if (sym < 256) {
            if (*on >= cap)
                return 0;
            out[(*on)++] = (u8)sym;
            continue;
        }
        if (sym == 256)
            return 1;
        if (sym > 285)
            return 0;
        extra = LENX[sym - 257];
        len = LENB[sym - 257];
        if (extra && !bget(b, extra, &extra))
            return 0;
        else if (!LENX[sym - 257])
            extra = 0;
        len += extra;
        if (!huff_decode(b, dh, &sym) || sym > 29)
            return 0;
        extra = DISTX[sym];
        dist = DISTB[sym];
        if (extra && !bget(b, extra, &extra))
            return 0;
        else if (!DISTX[sym])
            extra = 0;
        dist += extra;
        if (dist > *on || *on + len > cap)
            return 0;
        for (i = 0; i < len; i++)
            out[*on + i] = out[*on - dist + i];
        *on += len;
    }
}

static int inflate_zlib(const u8 *in, u32 n, u8 *out, u32 cap, u32 *on)
{
    Bits b;
    u32 last = 0, type, i;
    Huff lh, dh;
    u8 ll[288], dl[32];
    if (n < 6)
        return 0;
    if ((in[0] & 0x0F) != 8)
        return 0;
    if (((((u32)in[0] << 8) | in[1]) % 31u) != 0)
        return 0;
    if (in[1] & 0x20)
        return 0;
    b.p = in + 2;
    b.n = n - 6;
    b.i = 0;
    b.bit = 0;
    b.acc = 0;
    *on = 0;
    do {
        if (!bget(&b, 1, &last) || !bget(&b, 2, &type))
            return 0;
        if (type == 0) {
            u32 len, nlen;
            balign(&b);
            if (b.i + 4u > b.n)
                return 0;
            len = (u32)b.p[b.i] | ((u32)b.p[b.i + 1] << 8);
            nlen = (u32)b.p[b.i + 2] | ((u32)b.p[b.i + 3] << 8);
            b.i += 4;
            if ((len ^ 0xFFFFu) != nlen || b.i + len > b.n || *on + len > cap)
                return 0;
            zcopy(out + *on, b.p + b.i, len);
            b.i += len;
            *on += len;
        } else if (type == 1 || type == 2) {
            if (type == 1) {
                for (i = 0; i < 144; i++)
                    ll[i] = 8;
                for (; i < 256; i++)
                    ll[i] = 9;
                for (; i < 280; i++)
                    ll[i] = 7;
                for (; i < 288; i++)
                    ll[i] = 8;
                for (i = 0; i < 32; i++)
                    dl[i] = 5;
            } else {
                static const u8 ord[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
                u8 cl[19];
                Huff ch;
                u32 hlit, hdist, hclen, v, filled = 0;
                if (!bget(&b, 5, &hlit) || !bget(&b, 5, &hdist) || !bget(&b, 4, &hclen))
                    return 0;
                hlit += 257;
                hdist += 1;
                hclen += 4;
                zmem(cl, sizeof cl);
                for (i = 0; i < hclen; i++) {
                    if (!bget(&b, 3, &v))
                        return 0;
                    cl[ord[i]] = (u8)v;
                }
                if (!huff_build(&ch, cl, 19))
                    return 0;
                while (filled < hlit + hdist) {
                    if (!huff_decode(&b, &ch, &v))
                        return 0;
                    if (v < 16) {
                        if (filled < hlit)
                            ll[filled] = (u8)v;
                        else
                            dl[filled - hlit] = (u8)v;
                        filled++;
                    } else {
                        u32 rep = 0, prev = filled ? (filled - 1u < hlit ? ll[filled - 1u] : dl[filled - 1u - hlit]) : 0, k;
                        if (v == 16) {
                            if (!filled || !bget(&b, 2, &rep))
                                return 0;
                            rep += 3;
                        } else if (v == 17) {
                            if (!bget(&b, 3, &rep))
                                return 0;
                            rep += 3;
                            prev = 0;
                        } else {
                            if (!bget(&b, 7, &rep))
                                return 0;
                            rep += 11;
                            prev = 0;
                        }
                        if (filled + rep > hlit + hdist)
                            return 0;
                        for (k = 0; k < rep; k++, filled++) {
                            if (filled < hlit)
                                ll[filled] = (u8)prev;
                            else
                                dl[filled - hlit] = (u8)prev;
                        }
                    }
                }
                for (i = hlit; i < 288; i++)
                    ll[i] = 0;
                for (i = hdist; i < 32; i++)
                    dl[i] = 0;
            }
            if (!huff_build(&lh, ll, 288) || !huff_build(&dh, dl, 32))
                return 0;
            if (!inflate_block(&b, &lh, &dh, out, cap, on))
                return 0;
        } else
            return 0;
    } while (!last);
    if (adler32(out, *on) != rd32be(in + n - 4))
        return 0;
    return 1;
}

static int pdf_find(const u8 *p, u32 n, u32 from, const char *tok)
{
    u32 i, m = zlen(tok);
    if (!m || from >= n)
        return -1;
    for (i = from; i + m <= n; i++) {
        u32 k;
        for (k = 0; k < m; k++) {
            if (p[i + k] != (u8)tok[k])
                break;
        }
        if (k == m)
            return (int)i;
    }
    return -1;
}

static int pdf_has(const u8 *p, u32 n, const char *tok)
{
    return pdf_find(p, n, 0, tok) >= 0;
}

static int pdf_filter_kind(const u8 *dict, u32 n)
{
    /* 0 none, 1 flate, -1 unsupported */
    int f = pdf_find(dict, n, 0, "/Filter");
    if (f < 0)
        return 0;
    if (pdf_find(dict, n, (u32)f, "/FlateDecode") >= 0 || pdf_find(dict, n, (u32)f, "/Fl") >= 0) {
        if (pdf_find(dict, n, (u32)f, "/LZW") >= 0 || pdf_find(dict, n, (u32)f, "/ASCII85") >= 0 ||
            pdf_find(dict, n, (u32)f, "/DCTDecode") >= 0 || pdf_find(dict, n, (u32)f, "/JPXDecode") >= 0 ||
            pdf_find(dict, n, (u32)f, "/CCITTFaxDecode") >= 0 || pdf_find(dict, n, (u32)f, "/Crypt") >= 0)
            return -1;
        return 1;
    }
    return -1;
}

static int pdf_unescape(const u8 *s, u32 n, u32 *i, Out *o)
{
    u32 depth = 1;
    if (*i >= n || s[*i] != '(')
        return 0;
    (*i)++;
    while (*i < n && depth) {
        u8 c = s[(*i)++];
        if (c == '\\') {
            u32 oct = 0, k;
            if (*i >= n)
                return 0;
            c = s[(*i)++];
            if (c == 'n')
                c = '\n';
            else if (c == 'r')
                c = '\r';
            else if (c == 't')
                c = '\t';
            else if (c == 'b')
                c = '\b';
            else if (c == 'f')
                c = '\f';
            else if (c >= '0' && c <= '7') {
                oct = c - '0';
                for (k = 0; k < 2 && *i < n && s[*i] >= '0' && s[*i] <= '7'; k++)
                    oct = (oct << 3) + (s[(*i)++] - '0');
                c = (u8)oct;
            }
            if (c != '\r' && !o_put(o, (char)c))
                return 0;
            continue;
        }
        if (c == '(')
            depth++;
        else if (c == ')') {
            depth--;
            if (!depth)
                return 1;
        }
        if (c != '\r' && !o_put(o, (char)c))
            return 0;
    }
    return 0;
}

static int pdf_hex(const u8 *s, u32 n, u32 *i, Out *o)
{
    u32 v = 0, nib = 0;
    if (*i >= n || s[*i] != '<' || (*i + 1u < n && s[*i + 1u] == '<'))
        return 0;
    (*i)++;
    while (*i < n && s[*i] != '>') {
        int h;
        u8 c = s[(*i)++];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        h = js_hex((char)c);
        if (h < 0)
            return 0;
        v = (v << 4) | (u32)h;
        nib++;
        if (nib == 2) {
            if (v && !o_put(o, (char)v))
                return 0;
            v = 0;
            nib = 0;
        }
    }
    if (*i >= n || s[*i] != '>')
        return 0;
    (*i)++;
    if (nib && !o_put(o, (char)(v << 4)))
        return 0;
    return 1;
}

static int pdf_content(const u8 *s, u32 n, Out *o)
{
    u32 i = 0;
    int any = 0;
    while (i < n) {
        u8 c = s[i];
        if (c == '(') {
            if (!pdf_unescape(s, n, &i, o))
                return 0;
            any = 1;
            continue;
        }
        if (c == '<' && i + 1u < n && s[i + 1] != '<') {
            if (!pdf_hex(s, n, &i, o))
                return 0;
            any = 1;
            continue;
        }
        if (c == 'T' && i + 1u < n && (s[i + 1] == 'j' || s[i + 1] == 'J' || s[i + 1] == '*' || s[i + 1] == 'd' ||
                                       s[i + 1] == 'D')) {
            if (s[i + 1] == '*' || s[i + 1] == 'd' || s[i + 1] == 'D')
                o_need_nl(o);
            else if (!o_put(o, ' '))
                return 0;
            i += 2;
            continue;
        }
        if (c == '\'' || c == '"') {
            o_need_nl(o);
            i++;
            continue;
        }
        i++;
    }
    if (any)
        o_need_nl(o);
    return 1;
}

static int extract_pdf(const u8 *p, u32 n, Out *o, u32 *streams, u32 *flate)
{
    u32 at = 0;
    u8 *decoded;
    if (n < 5 || p[0] != '%' || p[1] != 'P' || p[2] != 'D' || p[3] != 'F')
        return 0;
    if (pdf_has(p, n, "/Encrypt"))
        return -4;
    decoded = (u8 *)VirtualAlloc(0, BD_DOC_PDF_STREAM, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!decoded)
        return -2;
    *streams = 0;
    *flate = 0;
    while (at < n) {
        int st = pdf_find(p, n, at, "stream");
        int dict0, en, kind;
        u32 body, end, dn = 0;
        const u8 *src;
        u32 sn;
        if (st < 0)
            break;
        if (st >= 3 && p[st - 1] != '\n' && p[st - 1] != '\r' && p[st - 1] != ' ') {
            at = (u32)st + 6u;
            continue;
        }
        dict0 = st > 512 ? st - 512 : 0;
        body = (u32)st + 6u;
        if (body < n && p[body] == '\r')
            body++;
        if (body < n && p[body] == '\n')
            body++;
        en = pdf_find(p, n, body, "endstream");
        if (en < 0) {
            VirtualFree(decoded, 0, MEM_RELEASE);
            return 0;
        }
        end = (u32)en;
        while (end > body && (p[end - 1u] == '\n' || p[end - 1u] == '\r'))
            end--;
        kind = pdf_filter_kind(p + dict0, (u32)st - (u32)dict0);
        (*streams)++;
        if (kind < 0) {
            VirtualFree(decoded, 0, MEM_RELEASE);
            return -4;
        }
        src = p + body;
        sn = end - body;
        if (kind == 1) {
            if (!inflate_zlib(src, sn, decoded, BD_DOC_PDF_STREAM, &dn)) {
                VirtualFree(decoded, 0, MEM_RELEASE);
                return 0;
            }
            src = decoded;
            sn = dn;
            (*flate)++;
        }
        if (!pdf_content(src, sn, o)) {
            VirtualFree(decoded, 0, MEM_RELEASE);
            return -2;
        }
        at = (u32)en + 9u;
    }
    VirtualFree(decoded, 0, MEM_RELEASE);
    return o->n ? 1 : 0;
}

static int read_all(const wchar_t *path, u8 **buf, u32 *n)
{
    HANDLE h;
    LARGE_INTEGER sz;
    DWORD got = 0;
    u8 *b;
    *buf = 0;
    *n = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, 0);
    if (h == INVALID_HANDLE_VALUE)
        return BD_DOC_IO;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) {
        CloseHandle(h);
        return BD_DOC_IO;
    }
    if ((u64)sz.QuadPart > BD_DOC_FILE_MAX) {
        CloseHandle(h);
        return BD_DOC_CAPACITY;
    }
    b = (u8 *)VirtualAlloc(0, (SIZE_T)sz.QuadPart + 1u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!b) {
        CloseHandle(h);
        return BD_DOC_CAPACITY;
    }
    if (sz.QuadPart && (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart)) {
        VirtualFree(b, 0, MEM_RELEASE);
        CloseHandle(h);
        return BD_DOC_IO;
    }
    CloseHandle(h);
    b[got] = 0;
    *buf = b;
    *n = got;
    return BD_DOC_OK;
}

int gv3_bd_docs_hash_file(const wchar_t *path, char hex[65])
{
    u8 *buf = 0;
    u32 n = 0;
    int rc;
    if (hex)
        hex[0] = 0;
    rc = read_all(path, &buf, &n);
    if (rc != BD_DOC_OK)
        return 0;
    sha_hex(buf, n, hex);
    VirtualFree(buf, 0, MEM_RELEASE);
    return 1;
}

int gv3_bd_docs_classify(const wchar_t *path, u32 *fmt)
{
    char u8path[BD_DOC_PATH * 3];
    char ext[16];
    u8 *buf = 0;
    u32 n = 0;
    int mag, rc;
    u32 f;
    if (fmt)
        *fmt = BD_DOC_FMT_NONE;
    if (!path || !fmt)
        return BD_DOC_INVALID;
    if (!wide_utf8(path, u8path, sizeof u8path))
        return BD_DOC_INVALID;
    if (denied_path(u8path))
        return BD_DOC_DENIED;
    rc = read_all(path, &buf, &n);
    if (rc != BD_DOC_OK)
        return rc;
    mag = sniff_magic(buf, n);
    VirtualFree(buf, 0, MEM_RELEASE);
    if (mag < 0)
        return BD_DOC_UNSUPPORTED;
    ext_of(u8path, ext, sizeof ext);
    f = fmt_from_ext(ext);
    if (mag == BD_DOC_FMT_PDF)
        f = BD_DOC_FMT_PDF;
    if (!f && mag == 0)
        f = BD_DOC_FMT_TEXT;
    *fmt = f;
    return f ? BD_DOC_OK : BD_DOC_UNSUPPORTED;
}

int gv3_bd_docs_ingest(const wchar_t *path, Gv3BdDoc *out)
{
    char u8path[BD_DOC_PATH * 3];
    char ext[16];
    char *decoded = 0;
    u8 *raw = 0;
    u32 n = 0, dn = 0, fmt;
    int mag, rc, xr;
    Out o;
    if (!out)
        return BD_DOC_INVALID;
    zmem(out, sizeof *out);
    if (!path)
        return fail(out, BD_DOC_INVALID, "null path");
    if (!wide_utf8(path, u8path, sizeof u8path))
        return fail(out, BD_DOC_INVALID, "path encoding");
    zcap(out->path, BD_DOC_PATH, u8path);
    if (denied_path(u8path))
        return fail(out, BD_DOC_DENIED, "denied path");
    rc = read_all(path, &raw, &n);
    if (rc == BD_DOC_CAPACITY)
        return fail(out, BD_DOC_CAPACITY, "file exceeds bound");
    if (rc != BD_DOC_OK)
        return fail(out, BD_DOC_IO, "cannot read file");
    out->bytes_in = n;
    sha_hex(raw, n, out->source_digest);
    mag = sniff_magic(raw, n);
    if (mag < 0) {
        VirtualFree(raw, 0, MEM_RELEASE);
        return fail(out, BD_DOC_UNSUPPORTED, "unsupported binary format");
    }
    ext_of(u8path, ext, sizeof ext);
    fmt = fmt_from_ext(ext);
    if (mag == BD_DOC_FMT_PDF)
        fmt = BD_DOC_FMT_PDF;
    if (!fmt) {
        if (!has_nul(raw, n) && utf8_ok(raw, n))
            fmt = BD_DOC_FMT_TEXT;
        else {
            VirtualFree(raw, 0, MEM_RELEASE);
            return fail(out, BD_DOC_UNSUPPORTED, "unsupported format");
        }
    }
    out->fmt = fmt;
    zcap(out->format, sizeof out->format, gv3_bd_docs_fmt_name(fmt));
    decoded = (char *)VirtualAlloc(0, BD_DOC_FILE_MAX + 4u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!decoded) {
        VirtualFree(raw, 0, MEM_RELEASE);
        return fail(out, BD_DOC_CAPACITY, "decode buffer");
    }
    zmem(&o, sizeof o);
    o.t = out->text;
    o.cap = BD_DOC_TEXT;
    out->text[0] = 0;
    if (fmt == BD_DOC_FMT_PDF) {
        xr = extract_pdf(raw, n, &o, &out->pdf_streams, &out->pdf_flate);
        VirtualFree(raw, 0, MEM_RELEASE);
        raw = 0;
        if (xr == -4) {
            VirtualFree(decoded, 0, MEM_RELEASE);
            return fail(out, BD_DOC_UNSUPPORTED, "pdf filter or encryption not native");
        }
        if (xr == -2) {
            VirtualFree(decoded, 0, MEM_RELEASE);
            return fail(out, BD_DOC_CAPACITY, "pdf extract bound");
        }
        if (xr != 1) {
            VirtualFree(decoded, 0, MEM_RELEASE);
            return fail(out, BD_DOC_CORRUPT, "pdf has no native text");
        }
    } else {
        if (!decode_text(raw, n, decoded, BD_DOC_FILE_MAX + 4u, &dn)) {
            VirtualFree(decoded, 0, MEM_RELEASE);
            VirtualFree(raw, 0, MEM_RELEASE);
            return fail(out, BD_DOC_UNSUPPORTED, "not native utf-8 or utf-16le text");
        }
        VirtualFree(raw, 0, MEM_RELEASE);
        raw = 0;
        if (fmt == BD_DOC_FMT_TEXT)
            xr = extract_plain(decoded, dn, &o) ? 1 : -2;
        else if (fmt == BD_DOC_FMT_MARKDOWN)
            xr = extract_markdown(decoded, dn, &o) ? 1 : -2;
        else if (fmt == BD_DOC_FMT_CSV)
            xr = extract_csv(decoded, dn, ',', &o, &out->records, &out->fields);
        else if (fmt == BD_DOC_FMT_TSV)
            xr = extract_csv(decoded, dn, '\t', &o, &out->records, &out->fields);
        else if (fmt == BD_DOC_FMT_JSON)
            xr = extract_json(decoded, dn, &o, &out->records);
        else if (fmt == BD_DOC_FMT_JSONL)
            xr = extract_jsonl(decoded, dn, &o, &out->records);
        else if (fmt == BD_DOC_FMT_XML)
            xr = extract_markup(decoded, dn, 0, &o) ? 1 : -2;
        else if (fmt == BD_DOC_FMT_HTML)
            xr = extract_markup(decoded, dn, 1, &o) ? 1 : -2;
        else
            xr = 0;
        VirtualFree(decoded, 0, MEM_RELEASE);
        decoded = 0;
        if (xr == -2)
            return fail(out, BD_DOC_CAPACITY, "structured bound");
        if (xr != 1)
            return fail(out, BD_DOC_CORRUPT, "structured parse failed");
    }
    if (decoded)
        VirtualFree(decoded, 0, MEM_RELEASE);
    out->bytes_out = o.n;
    out->lines = o.lines;
    out->truncated = o.truncated;
    if (!o.n)
        return fail(out, BD_DOC_EMPTY, "empty extract");
    sha_hex(out->text, out->bytes_out, out->text_digest);
    finish_title(out, out->text);
    out->err[0] = 0;
    return BD_DOC_OK;
}
