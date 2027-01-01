/* Historical question-score persistence. Kernel32 only, no CRT.
   Retention path is caller-supplied. Documented default lives under the
   W1C evidence directory and does not overwrite sealed certification files.
*/
#include "gv3_qscore.h"

static Gv3QsResult s_hist[GV3_QS_HIST_MAX];
static gv3_qs_u32 s_nhist;
static char s_iobuf[16384];
static char s_line[768];
static Gv3QsResult s_cur;

static void qh_zero(void *d, gv3_qs_u64 n)
{
    gv3_qs_u8 *p = (gv3_qs_u8 *)d;
    while (n--)
        *p++ = 0;
}

static void qh_copy(void *d, const void *s, gv3_qs_u64 n)
{
    gv3_qs_u8 *a = (gv3_qs_u8 *)d;
    const gv3_qs_u8 *b = (const gv3_qs_u8 *)s;
    while (n--)
        *a++ = *b++;
}

static gv3_qs_u32 qh_len(const char *s)
{
    gv3_qs_u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void qh_widen(const char *s, wchar_t *w, gv3_qs_u32 cap)
{
    gv3_qs_u32 i = 0;
    if (!cap)
        return;
    if (s) {
        while (s[i] && i + 1u < cap) {
            w[i] = (wchar_t)(gv3_qs_u8)s[i];
            i++;
        }
    }
    w[i] = 0;
}

static int qh_cat(char *d, gv3_qs_u32 cap, gv3_qs_u32 *n, const char *s)
{
    if (!d || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}

static int qh_cat_u32(char *d, gv3_qs_u32 cap, gv3_qs_u32 *n, gv3_qs_u32 v)
{
    char t[12];
    gv3_qs_u32 i = 11;
    t[11] = 0;
    if (!v)
        t[--i] = '0';
    else {
        while (v) {
            t[--i] = (char)('0' + (v % 10u));
            v /= 10u;
        }
    }
    return qh_cat(d, cap, n, t + i);
}

static int qh_write(const char *path, const char *data, gv3_qs_u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    wchar_t w[GV3_QS_PATH];
    qh_widen(path, w, GV3_QS_PATH);
    h = CreateFileW(w, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (len && (!WriteFile(h, data, len, &wr, 0) || wr != len)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int qh_read(const char *path, char *out, gv3_qs_u32 cap, gv3_qs_u32 *got)
{
    HANDLE h;
    DWORD n = 0;
    wchar_t w[GV3_QS_PATH];
    if (got)
        *got = 0;
    if (!out || cap < 2u)
        return 0;
    out[0] = 0;
    qh_widen(path, w, GV3_QS_PATH);
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!ReadFile(h, out, cap - 1u, &n, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    out[n] = 0;
    if (got)
        *got = n;
    return 1;
}

static int qh_starts(const char *s, const char *p)
{
    if (!s || !p)
        return 0;
    while (*p) {
        if (*s != *p)
            return 0;
        s++;
        p++;
    }
    return 1;
}

static int qh_parse_u32(const char *s, gv3_qs_u32 *out)
{
    gv3_qs_u32 v = 0, n = 0;
    if (!s || !out)
        return 0;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s < '0' || *s > '9')
        return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10u + (gv3_qs_u32)(*s - '0');
        s++;
        n++;
        if (n > 9u)
            return 0;
    }
    *out = v;
    return 1;
}

static void qh_rest(const char *line, char *out, gv3_qs_u32 cap)
{
    gv3_qs_u32 i = 0;
    if (!out || !cap)
        return;
    out[0] = 0;
    if (!line)
        return;
    while (line[i] && i + 1u < cap) {
        out[i] = line[i];
        i++;
    }
    out[i] = 0;
}

int gv3_qs_hist_clear(void)
{
    qh_zero(s_hist, sizeof s_hist);
    s_nhist = 0;
    return GV3_QS_OK;
}

int gv3_qs_hist_add(const Gv3QsResult *r)
{
    if (!r || !r->scored)
        return GV3_QS_INVALID;
    if (s_nhist >= GV3_QS_HIST_MAX)
        return GV3_QS_CAPACITY;
    qh_copy(&s_hist[s_nhist], r, sizeof *r);
    s_nhist++;
    return GV3_QS_OK;
}

gv3_qs_u32 gv3_qs_hist_count(void)
{
    return s_nhist;
}

int gv3_qs_hist_get(gv3_qs_u32 index, Gv3QsResult *out)
{
    if (!out || index >= s_nhist)
        return GV3_QS_INVALID;
    qh_copy(out, &s_hist[index], sizeof *out);
    return GV3_QS_OK;
}

int gv3_qs_hist_save(const char *path)
{
    char *buf = s_iobuf;
    gv3_qs_u32 n = 0, i;
    if (!path || !path[0])
        return GV3_QS_INVALID;
    buf[0] = 0;
    if (!qh_cat(buf, sizeof s_iobuf, &n, "GV3QSCORE 1\r\nN ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, s_nhist) ||
        !qh_cat(buf, sizeof s_iobuf, &n, "\r\n"))
        return GV3_QS_CAPACITY;
    for (i = 0; i < s_nhist; i++) {
        const Gv3QsResult *r = &s_hist[i];
        if (!qh_cat(buf, sizeof s_iobuf, &n, "BEGIN\r\nQ ") || !qh_cat(buf, sizeof s_iobuf, &n, r->question) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nA ") || !qh_cat(buf, sizeof s_iobuf, &n, r->answer) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nE ") || !qh_cat(buf, sizeof s_iobuf, &n, r->expected) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nS ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->total) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nERR ") || !qh_cat(buf, sizeof s_iobuf, &n, r->errors) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nLAT ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->latency_ms) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nEXT ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->external_assist) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nC ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->dim_correctness) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nR ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->dim_reasoning) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nI ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->dim_instruction) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nK ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->dim_completeness) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nV ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->dim_evidence) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nL ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->dim_clarity) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nU ") || !qh_cat_u32(buf, sizeof s_iobuf, &n, r->dim_uncertainty) ||
            !qh_cat(buf, sizeof s_iobuf, &n, "\r\nEND\r\n"))
            return GV3_QS_CAPACITY;
    }
    if (!qh_write(path, buf, n))
        return GV3_QS_IO;
    return GV3_QS_OK;
}

int gv3_qs_hist_load(const char *path)
{
    char *buf = s_iobuf;
    char *line = s_line;
    gv3_qs_u32 got = 0, i = 0, line_n;
    int in = 0;
    gv3_qs_u32 expect_n = 0, seen = 0;
    if (!path || !path[0])
        return GV3_QS_INVALID;
    if (!qh_read(path, buf, sizeof s_iobuf, &got))
        return GV3_QS_IO;
    gv3_qs_hist_clear();
    qh_zero(&s_cur, sizeof s_cur);
    while (buf[i]) {
        line_n = 0;
        while (buf[i] && buf[i] != '\n' && line_n + 1u < sizeof s_line) {
            if (buf[i] != '\r')
                line[line_n++] = buf[i];
            i++;
        }
        if (buf[i] == '\n')
            i++;
        line[line_n] = 0;
        if (!line[0])
            continue;
        if (qh_starts(line, "GV3QSCORE "))
            continue;
        if (qh_starts(line, "N ")) {
            if (!qh_parse_u32(line + 2, &expect_n))
                return GV3_QS_INVALID;
            continue;
        }
        if (qh_starts(line, "BEGIN")) {
            qh_zero(&s_cur, sizeof s_cur);
            in = 1;
            continue;
        }
        if (!in)
            return GV3_QS_INVALID;
        if (qh_starts(line, "Q "))
            qh_rest(line + 2, s_cur.question, GV3_QS_Q_MAX);
        else if (qh_starts(line, "A "))
            qh_rest(line + 2, s_cur.answer, GV3_QS_A_MAX);
        else if (qh_starts(line, "E "))
            qh_rest(line + 2, s_cur.expected, GV3_QS_E_MAX);
        else if (qh_starts(line, "ERR "))
            qh_rest(line + 4, s_cur.errors, GV3_QS_ERR_MAX);
        else if (qh_starts(line, "S ")) {
            if (!qh_parse_u32(line + 2, &s_cur.total))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "LAT ")) {
            if (!qh_parse_u32(line + 4, &s_cur.latency_ms))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "EXT ")) {
            if (!qh_parse_u32(line + 4, &s_cur.external_assist))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "C ")) {
            if (!qh_parse_u32(line + 2, &s_cur.dim_correctness))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "R ")) {
            if (!qh_parse_u32(line + 2, &s_cur.dim_reasoning))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "I ")) {
            if (!qh_parse_u32(line + 2, &s_cur.dim_instruction))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "K ")) {
            if (!qh_parse_u32(line + 2, &s_cur.dim_completeness))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "V ")) {
            if (!qh_parse_u32(line + 2, &s_cur.dim_evidence))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "L ")) {
            if (!qh_parse_u32(line + 2, &s_cur.dim_clarity))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "U ")) {
            if (!qh_parse_u32(line + 2, &s_cur.dim_uncertainty))
                return GV3_QS_INVALID;
        } else if (qh_starts(line, "END")) {
            s_cur.scored = 1;
            s_cur.status = GV3_QS_OK;
            if (gv3_qs_hist_add(&s_cur) != GV3_QS_OK)
                return GV3_QS_CAPACITY;
            seen++;
            in = 0;
        } else
            return GV3_QS_INVALID;
    }
    if (in)
        return GV3_QS_INVALID;
    if (expect_n && seen != expect_n)
        return GV3_QS_MISMATCH;
    return GV3_QS_OK;
}
