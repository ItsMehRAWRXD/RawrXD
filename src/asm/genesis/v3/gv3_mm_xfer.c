/* Bounded cross-modal semantic transfer and textual back-check.
   Kernel32 only, no CRT.
*/
#include "gv3_mm_xfer.h"

static void xf_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 xf_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int xf_eq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i])
            return 0;
        i++;
    }
    return a[i] == b[i];
}

static int xf_starts(const char *s, const char *p)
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

static void xf_copy_str(char *dst, u32 cap, const char *s)
{
    u32 i = 0;
    if (!dst || !cap)
        return;
    if (!s) {
        dst[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        dst[i] = s[i];
        i++;
    }
    dst[i] = 0;
}

static int xf_append(char *dst, u32 cap, u32 *n, const char *s)
{
    u32 i = 0;
    if (!dst || !n || !s)
        return 0;
    while (s[i]) {
        if (*n + 1u >= cap)
            return 0;
        dst[*n] = s[i];
        (*n)++;
        i++;
    }
    dst[*n] = 0;
    return 1;
}

static int xf_append_u32(char *dst, u32 cap, u32 *n, u32 v)
{
    char tmp[12];
    u32 k = 0, i;
    if (v == 0)
        return xf_append(dst, cap, n, "0");
    while (v && k < 11u) {
        tmp[k++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (i = 0; i < k; i++) {
        char one[2];
        one[0] = tmp[k - 1u - i];
        one[1] = 0;
        if (!xf_append(dst, cap, n, one))
            return 0;
    }
    return 1;
}

static int xf_append_i64(char *dst, u32 cap, u32 *n, i64 v)
{
    u32 u;
    if (v < 0) {
        if (!xf_append(dst, cap, n, "-"))
            return 0;
        v = -v;
    }
    if (v < 0)
        return 0;
    u = (u32)v;
    return xf_append_u32(dst, cap, n, u);
}

static int xf_parse_u32(const char *s, u32 *i, u32 *out)
{
    u32 v = 0, digits = 0;
    if (!s || !i || !out)
        return 0;
    if (s[*i] < '0' || s[*i] > '9')
        return 0;
    while (s[*i] >= '0' && s[*i] <= '9') {
        if (v > 100000000u)
            return 0;
        v = v * 10u + (u32)(s[*i] - '0');
        (*i)++;
        digits++;
        if (digits > 10u)
            return 0;
    }
    *out = v;
    return digits != 0;
}

static int xf_parse_i64(const char *s, u32 *i, i64 *out)
{
    u32 v = 0;
    int neg = 0;
    if (!s || !i || !out)
        return 0;
    if (s[*i] == '-') {
        neg = 1;
        (*i)++;
    }
    if (!xf_parse_u32(s, i, &v))
        return 0;
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}

static int xf_token(const char *s, u32 *i, const char *key, u32 *out_u, i64 *out_i, int as_i64)
{
    u32 klen, j;
    if (!s || !i || !key)
        return 0;
    klen = xf_len(key);
    if (!xf_starts(s + *i, key))
        return 0;
    *i += klen;
    if (as_i64) {
        if (!out_i || !xf_parse_i64(s, i, out_i))
            return 0;
    } else {
        if (!out_u || !xf_parse_u32(s, i, out_u))
            return 0;
    }
    j = *i;
    if (s[j] == ' ')
        (*i)++;
    return 1;
}

static int xf_write_file(const char *path, const char *text)
{
    HANDLE h;
    DWORD wrote, n;
    if (!path || !path[0] || !text)
        return GV3_MM_XF_INVALID;
    n = xf_len(text);
    if (!n)
        return GV3_MM_XF_INVALID;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_MM_XF_INVALID;
    wrote = 0;
    if (!WriteFile(h, text, n, &wrote, 0) || wrote != n) {
        CloseHandle(h);
        return GV3_MM_XF_INVALID;
    }
    CloseHandle(h);
    return GV3_MM_XF_OK;
}

int gv3_mm_xf_clear(Gv3MmXferRec *rec)
{
    if (!rec)
        return GV3_MM_XF_INVALID;
    xf_zero(rec, sizeof *rec);
    return GV3_MM_XF_OK;
}

int gv3_mm_xf_from_image(const Gv3MmImgFeat *feat, Gv3MmXferRec *rec)
{
    int rc;
    if (!feat || !rec)
        return GV3_MM_XF_INVALID;
    xf_zero(rec, sizeof *rec);
    if (!feat->w || !feat->h)
        return GV3_MM_XF_INVALID;
    rc = gv3_mm_img_label(feat, rec->label, GV3_MM_XF_LABEL);
    if (rc != GV3_MM_IMG_OK)
        return GV3_MM_XF_INVALID;
    rec->w = feat->w;
    rec->h = feat->h;
    rec->n_red = feat->n_red;
    rec->n_blue = feat->n_blue;
    rec->red_cx = feat->red_cx;
    rec->blue_cx = feat->blue_cx;
    rec->valid = 1;
    return GV3_MM_XF_OK;
}

int gv3_mm_xf_to_text(const Gv3MmXferRec *rec, char *out, u32 cap, u32 *n_out)
{
    u32 n = 0;
    if (!rec || !out || cap < 16u || !rec->valid || !rec->label[0])
        return GV3_MM_XF_INVALID;
    out[0] = 0;
    if (!xf_append(out, cap, &n, "GV3MM1 LABEL="))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append(out, cap, &n, rec->label))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append(out, cap, &n, " W="))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append_u32(out, cap, &n, rec->w))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append(out, cap, &n, " H="))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append_u32(out, cap, &n, rec->h))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append(out, cap, &n, " NRED="))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append_u32(out, cap, &n, rec->n_red))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append(out, cap, &n, " NBLUE="))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append_u32(out, cap, &n, rec->n_blue))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append(out, cap, &n, " RCX="))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append_i64(out, cap, &n, rec->red_cx))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append(out, cap, &n, " BCX="))
        return GV3_MM_XF_CAPACITY;
    if (!xf_append_i64(out, cap, &n, rec->blue_cx))
        return GV3_MM_XF_CAPACITY;
    if (n_out)
        *n_out = n;
    return GV3_MM_XF_OK;
}

int gv3_mm_xf_from_text(const char *text, Gv3MmXferRec *rec)
{
    u32 i = 0, n;
    if (!text || !rec)
        return GV3_MM_XF_INVALID;
    xf_zero(rec, sizeof *rec);
    if (!xf_starts(text, "GV3MM1 LABEL="))
        return GV3_MM_XF_INVALID;
    i = 13;
    n = 0;
    while (text[i] && text[i] != ' ' && n + 1u < GV3_MM_XF_LABEL) {
        rec->label[n++] = text[i++];
    }
    rec->label[n] = 0;
    if (!n || text[i] != ' ')
        return GV3_MM_XF_INVALID;
    i++;
    if (!xf_token(text, &i, "W=", &rec->w, 0, 0))
        return GV3_MM_XF_INVALID;
    if (!xf_token(text, &i, "H=", &rec->h, 0, 0))
        return GV3_MM_XF_INVALID;
    if (!xf_token(text, &i, "NRED=", &rec->n_red, 0, 0))
        return GV3_MM_XF_INVALID;
    if (!xf_token(text, &i, "NBLUE=", &rec->n_blue, 0, 0))
        return GV3_MM_XF_INVALID;
    if (!xf_token(text, &i, "RCX=", 0, &rec->red_cx, 1))
        return GV3_MM_XF_INVALID;
    if (!xf_token(text, &i, "BCX=", 0, &rec->blue_cx, 1))
        return GV3_MM_XF_INVALID;
    if (text[i] != 0)
        return GV3_MM_XF_INVALID;
    if (!rec->w || !rec->h)
        return GV3_MM_XF_INVALID;
    rec->valid = 1;
    return GV3_MM_XF_OK;
}

int gv3_mm_xf_backcheck(const Gv3MmXferRec *a, const Gv3MmXferRec *b)
{
    if (!a || !b || !a->valid || !b->valid)
        return GV3_MM_XF_INVALID;
    if (!xf_eq(a->label, b->label))
        return GV3_MM_XF_REJECT;
    if (a->w != b->w || a->h != b->h)
        return GV3_MM_XF_REJECT;
    if (a->n_red != b->n_red || a->n_blue != b->n_blue)
        return GV3_MM_XF_REJECT;
    if (a->red_cx != b->red_cx || a->blue_cx != b->blue_cx)
        return GV3_MM_XF_REJECT;
    return GV3_MM_XF_OK;
}

int gv3_mm_xf_save_text_file(const char *text, const char *path)
{
    return xf_write_file(path, text);
}
