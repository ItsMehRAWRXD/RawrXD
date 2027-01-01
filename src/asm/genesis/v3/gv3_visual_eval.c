/* Independent visual quality evaluation against a structured visual spec.
   Kernel32 only, no CRT. Integer proxies only. Not a human 85/100 score
   and not a claim of frontier artwork quality.
*/
#include "gv3_visual_eval.h"

static void ve_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void ve_copy(void *d, const void *s, u64 n)
{
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    while (n--)
        *a++ = *b++;
}

static void ve_puts(char *dst, u32 cap, const char *s)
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

static int ve_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (!out || v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static u32 ve_absdiff(u32 a, u32 b)
{
    return a > b ? a - b : b - a;
}

static u32 ve_max3(u32 a, u32 b, u32 c)
{
    u32 m = a > b ? a : b;
    return m > c ? m : c;
}

static u32 ve_luma(u32 r, u32 g, u32 bl)
{
    return (77u * r + 150u * g + 29u * bl) >> 8;
}

static int ve_color_ok(u32 r, u32 g, u32 bl)
{
    return r <= 255u && g <= 255u && bl <= 255u;
}

static int ve_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static int buf_ok(const Gv3VeBuf *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (b->w > GV3_VE_MAX_DIM || b->h > GV3_VE_MAX_DIM)
        return 0;
    if (b->bpp != GV3_VE_BPP_RGB)
        return 0;
    if (!ve_mul_ok(b->w, b->h, &pixels) || pixels > GV3_VE_MAX_PIXELS)
        return 0;
    if (!ve_mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return 0;
    return 1;
}

static int pix_get(const Gv3VeBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 i;
    if (!buf_ok(b) || !r || !g || !bl || x >= b->w || y >= b->h)
        return 0;
    i = (y * b->w + x) * 3u;
    if (i + 3u > b->bytes)
        return 0;
    *r = b->px[i];
    *g = b->px[i + 1u];
    *bl = b->px[i + 2u];
    return 1;
}

static int near_rgb(u32 r, u32 g, u32 bl, u32 pr, u32 pg, u32 pb, u32 tol)
{
    u32 d = ve_max3(ve_absdiff(r, pr), ve_absdiff(g, pg), ve_absdiff(bl, pb));
    return d <= tol;
}

static u64 fnv_bytes(const u8 *p, u32 n)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!p)
        return 0;
    for (i = 0; i < n; i++) {
        h ^= (u64)p[i];
        h *= 1099511628211ull;
    }
    return h;
}

static int spec_ok(const Gv3VeSpec *s)
{
    u32 i;
    if (!s || !s->parsed)
        return 0;
    if (!s->expect_w || !s->expect_h)
        return 0;
    if (s->expect_w > GV3_VE_MAX_DIM || s->expect_h > GV3_VE_MAX_DIM)
        return 0;
    if (!s->npal || s->npal > GV3_VE_MAX_PAL)
        return 0;
    if (s->nobj > GV3_VE_MAX_OBJ || s->nrel > GV3_VE_MAX_REL)
        return 0;
    if (s->pal_tol > 255u || s->min_pal_hit > 100u)
        return 0;
    if (s->min_contrast > 255u || s->min_orig_diff > 100u)
        return 0;
    for (i = 0; i < s->npal; i++) {
        if (!ve_color_ok(s->pal_r[i], s->pal_g[i], s->pal_b[i]))
            return 0;
    }
    for (i = 0; i < s->nobj; i++) {
        if (!s->obj[i].used || !ve_color_ok(s->obj[i].r, s->obj[i].g, s->obj[i].b))
            return 0;
        if (s->obj[i].tol > 255u)
            return 0;
    }
    for (i = 0; i < s->nrel; i++) {
        if (s->rel[i].kind < GV3_VE_REL_LEFT_OF || s->rel[i].kind > GV3_VE_REL_BESIDE)
            return 0;
        if (s->rel[i].kind == GV3_VE_REL_CENTER) {
            if (s->rel[i].a >= s->nobj)
                return 0;
        } else if (s->rel[i].a >= s->nobj || s->rel[i].b >= s->nobj || s->rel[i].a == s->rel[i].b) {
            return 0;
        }
    }
    return 1;
}

static int score_fail(Gv3VeScore *out, int code, const char *reason)
{
    if (out) {
        out->status = code;
        out->accepted = 0;
        ve_puts(out->reason, GV3_VE_REASON, reason);
    }
    return code;
}

int gv3_ve_buf_clear(Gv3VeBuf *b)
{
    if (!b)
        return GV3_VE_INVALID;
    ve_zero(b, sizeof *b);
    return GV3_VE_OK;
}

int gv3_ve_buf_create(Gv3VeBuf *b, u32 w, u32 h)
{
    u32 pixels, bytes;
    void *px;
    if (!b)
        return GV3_VE_INVALID;
    if (b->owned && b->px)
        gv3_ve_buf_destroy(b);
    ve_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_VE_INVALID;
    if (w > GV3_VE_MAX_DIM || h > GV3_VE_MAX_DIM)
        return GV3_VE_CAPACITY;
    if (!ve_mul_ok(w, h, &pixels) || pixels > GV3_VE_MAX_PIXELS)
        return GV3_VE_CAPACITY;
    if (!ve_mul_ok(pixels, GV3_VE_BPP_RGB, &bytes) || !bytes)
        return GV3_VE_CAPACITY;
    px = VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_VE_OOM;
    b->w = w;
    b->h = h;
    b->bpp = GV3_VE_BPP_RGB;
    b->bytes = bytes;
    b->px = (u8 *)px;
    b->owned = 1;
    b->fmt = GV3_VE_FMT_RGB8;
    ve_zero(b->px, bytes);
    return GV3_VE_OK;
}

void gv3_ve_buf_destroy(Gv3VeBuf *b)
{
    if (!b)
        return;
    if (b->owned && b->px)
        VirtualFree(b->px, 0, MEM_RELEASE);
    ve_zero(b, sizeof *b);
}

int gv3_ve_buf_bind(Gv3VeBuf *b, u8 *px, u32 w, u32 h, u32 nbytes)
{
    u32 pixels, bytes;
    if (!b || !px)
        return GV3_VE_INVALID;
    if (b->owned && b->px)
        gv3_ve_buf_destroy(b);
    ve_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_VE_INVALID;
    if (w > GV3_VE_MAX_DIM || h > GV3_VE_MAX_DIM)
        return GV3_VE_CAPACITY;
    if (!ve_mul_ok(w, h, &pixels) || pixels > GV3_VE_MAX_PIXELS)
        return GV3_VE_CAPACITY;
    if (!ve_mul_ok(pixels, GV3_VE_BPP_RGB, &bytes) || !bytes)
        return GV3_VE_CAPACITY;
    if (nbytes != bytes)
        return GV3_VE_MISMATCH;
    b->w = w;
    b->h = h;
    b->bpp = GV3_VE_BPP_RGB;
    b->bytes = bytes;
    b->px = px;
    b->owned = 0;
    b->fmt = GV3_VE_FMT_RGB8;
    return GV3_VE_OK;
}

int gv3_ve_detect_format(const u8 *in, u32 n, u32 *fmt_out)
{
    if (!fmt_out)
        return GV3_VE_INVALID;
    *fmt_out = GV3_VE_FMT_NONE;
    if (!in || n < 2u)
        return GV3_VE_INVALID;
    if (in[0] == 'P' && in[1] == '6') {
        *fmt_out = GV3_VE_FMT_PPM_P6;
        return GV3_VE_OK;
    }
    *fmt_out = GV3_VE_FMT_UNSUPPORTED;
    return GV3_VE_UNSUPPORTED;
}

static int ppm_skip(const u8 *in, u32 n, u32 *i)
{
    if (!in || !i)
        return 0;
    while (*i < n) {
        if (ve_space(in[*i])) {
            (*i)++;
            continue;
        }
        if (in[*i] == '#') {
            while (*i < n && in[*i] != '\n')
                (*i)++;
            continue;
        }
        break;
    }
    return *i < n;
}

static int ppm_u32(const u8 *in, u32 n, u32 *i, u32 *out)
{
    u32 v = 0;
    u32 digits = 0;
    if (!ppm_skip(in, n, i) || !out)
        return 0;
    if (in[*i] < '0' || in[*i] > '9')
        return 0;
    while (*i < n && in[*i] >= '0' && in[*i] <= '9') {
        if (v > 16384u)
            return 0;
        v = v * 10u + (u32)(in[*i] - '0');
        (*i)++;
        digits++;
        if (digits > 8u)
            return 0;
    }
    *out = v;
    return digits != 0;
}

int gv3_ve_load_ppm_mem(const u8 *in, u32 n, Gv3VeBuf *out)
{
    u32 i, w, h, maxv, pixels, bytes, fmt;
    int rc;
    if (!out)
        return GV3_VE_INVALID;
    if (out->owned && out->px)
        gv3_ve_buf_destroy(out);
    ve_zero(out, sizeof *out);
    if (!in || n < 8u)
        return GV3_VE_INVALID;
    rc = gv3_ve_detect_format(in, n, &fmt);
    if (rc != GV3_VE_OK)
        return rc;
    i = 2;
    if (!ppm_u32(in, n, &i, &w) || !ppm_u32(in, n, &i, &h) || !ppm_u32(in, n, &i, &maxv))
        return GV3_VE_INVALID;
    if (i >= n || !ve_space(in[i]))
        return GV3_VE_INVALID;
    i++;
    if (maxv != 255u)
        return GV3_VE_UNSUPPORTED;
    if (!w || !h)
        return GV3_VE_INVALID;
    if (w > GV3_VE_MAX_DIM || h > GV3_VE_MAX_DIM)
        return GV3_VE_CAPACITY;
    if (!ve_mul_ok(w, h, &pixels) || pixels > GV3_VE_MAX_PIXELS)
        return GV3_VE_CAPACITY;
    if (!ve_mul_ok(pixels, 3u, &bytes) || !bytes)
        return GV3_VE_CAPACITY;
    if (i + bytes > n)
        return GV3_VE_INVALID;
    rc = gv3_ve_buf_create(out, w, h);
    if (rc != GV3_VE_OK)
        return rc;
    ve_copy(out->px, in + i, bytes);
    out->fmt = GV3_VE_FMT_PPM_P6;
    return GV3_VE_OK;
}

int gv3_ve_load_file(const char *path, Gv3VeBuf *out)
{
    HANDLE h;
    DWORD sz, got, hi;
    u8 *mem;
    int rc;
    if (!out)
        return GV3_VE_INVALID;
    if (out->owned && out->px)
        gv3_ve_buf_destroy(out);
    ve_zero(out, sizeof *out);
    if (!path || !path[0])
        return GV3_VE_INVALID;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_VE_MISSING;
    hi = 0;
    sz = GetFileSize(h, &hi);
    if (sz == INVALID_FILE_SIZE || hi != 0) {
        CloseHandle(h);
        return GV3_VE_INVALID;
    }
    if (!sz) {
        CloseHandle(h);
        return GV3_VE_INVALID;
    }
    if (sz > GV3_VE_MAX_FILE) {
        CloseHandle(h);
        return GV3_VE_CAPACITY;
    }
    mem = (u8 *)VirtualAlloc(0, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        CloseHandle(h);
        return GV3_VE_OOM;
    }
    got = 0;
    if (!ReadFile(h, mem, sz, &got, 0) || got != sz) {
        VirtualFree(mem, 0, MEM_RELEASE);
        CloseHandle(h);
        return GV3_VE_INVALID;
    }
    CloseHandle(h);
    rc = gv3_ve_load_ppm_mem(mem, sz, out);
    VirtualFree(mem, 0, MEM_RELEASE);
    return rc;
}

int gv3_ve_fnv64(const Gv3VeBuf *b, u64 *out)
{
    if (!out)
        return GV3_VE_INVALID;
    *out = 0;
    if (!buf_ok(b))
        return GV3_VE_INVALID;
    *out = fnv_bytes(b->px, b->bytes);
    return GV3_VE_OK;
}

int gv3_ve_spec_clear(Gv3VeSpec *s)
{
    if (!s)
        return GV3_VE_INVALID;
    ve_zero(s, sizeof *s);
    s->pal_tol = 24u;
    s->min_pal_hit = 80u;
    s->min_contrast = 40u;
    s->min_detail = 2u;
    s->min_orig_diff = 5u;
    return GV3_VE_OK;
}

int gv3_ve_spec_set_dims(Gv3VeSpec *s, u32 w, u32 h)
{
    u32 pixels;
    if (!s)
        return GV3_VE_INVALID;
    if (!w || !h)
        return GV3_VE_INVALID;
    if (w > GV3_VE_MAX_DIM || h > GV3_VE_MAX_DIM)
        return GV3_VE_CAPACITY;
    if (!ve_mul_ok(w, h, &pixels) || pixels > GV3_VE_MAX_PIXELS)
        return GV3_VE_CAPACITY;
    s->expect_w = w;
    s->expect_h = h;
    s->parsed = 0;
    return GV3_VE_OK;
}

int gv3_ve_spec_set_palette_gate(Gv3VeSpec *s, u32 pal_tol, u32 min_pal_hit)
{
    if (!s)
        return GV3_VE_INVALID;
    if (pal_tol > 255u || min_pal_hit > 100u)
        return GV3_VE_INVALID;
    s->pal_tol = pal_tol;
    s->min_pal_hit = min_pal_hit;
    s->parsed = 0;
    return GV3_VE_OK;
}

int gv3_ve_spec_set_proxy_gate(Gv3VeSpec *s, u32 min_contrast, u32 min_detail)
{
    if (!s)
        return GV3_VE_INVALID;
    if (min_contrast > 255u)
        return GV3_VE_INVALID;
    s->min_contrast = min_contrast;
    s->min_detail = min_detail;
    s->parsed = 0;
    return GV3_VE_OK;
}

int gv3_ve_spec_set_original_gate(Gv3VeSpec *s, u32 require_original, u32 min_orig_diff)
{
    if (!s)
        return GV3_VE_INVALID;
    if (min_orig_diff > 100u)
        return GV3_VE_INVALID;
    s->require_original = require_original ? 1u : 0u;
    s->min_orig_diff = min_orig_diff;
    s->parsed = 0;
    return GV3_VE_OK;
}

int gv3_ve_spec_add_pal(Gv3VeSpec *s, u32 r, u32 g, u32 b)
{
    if (!s)
        return GV3_VE_INVALID;
    if (!ve_color_ok(r, g, b))
        return GV3_VE_INVALID;
    if (s->npal >= GV3_VE_MAX_PAL)
        return GV3_VE_CAPACITY;
    s->pal_r[s->npal] = r;
    s->pal_g[s->npal] = g;
    s->pal_b[s->npal] = b;
    s->npal++;
    s->parsed = 0;
    return GV3_VE_OK;
}

int gv3_ve_spec_add_obj(Gv3VeSpec *s, u32 r, u32 g, u32 b, u32 tol, u32 min_cover, u32 *id_out)
{
    if (!s)
        return GV3_VE_INVALID;
    if (!ve_color_ok(r, g, b) || tol > 255u)
        return GV3_VE_INVALID;
    if (s->nobj >= GV3_VE_MAX_OBJ)
        return GV3_VE_CAPACITY;
    s->obj[s->nobj].used = 1;
    s->obj[s->nobj].r = r;
    s->obj[s->nobj].g = g;
    s->obj[s->nobj].b = b;
    s->obj[s->nobj].tol = tol;
    s->obj[s->nobj].min_cover = min_cover ? min_cover : 8u;
    if (id_out)
        *id_out = s->nobj;
    s->nobj++;
    s->parsed = 0;
    return GV3_VE_OK;
}

int gv3_ve_spec_add_rel(Gv3VeSpec *s, u32 kind, u32 a, u32 b)
{
    if (!s)
        return GV3_VE_INVALID;
    if (kind < GV3_VE_REL_LEFT_OF || kind > GV3_VE_REL_BESIDE)
        return GV3_VE_UNSUPPORTED;
    if (s->nrel >= GV3_VE_MAX_REL)
        return GV3_VE_CAPACITY;
    s->rel[s->nrel].kind = kind;
    s->rel[s->nrel].a = a;
    s->rel[s->nrel].b = b;
    s->nrel++;
    s->parsed = 0;
    return GV3_VE_OK;
}

int gv3_ve_spec_validate(Gv3VeSpec *s)
{
    if (!s)
        return GV3_VE_INVALID;
    s->parsed = 1;
    if (!spec_ok(s)) {
        s->parsed = 0;
        if (!s->expect_w || !s->expect_h || !s->npal)
            return GV3_VE_INVALID;
        if (s->expect_w > GV3_VE_MAX_DIM || s->expect_h > GV3_VE_MAX_DIM)
            return GV3_VE_CAPACITY;
        return GV3_VE_INVALID;
    }
    return GV3_VE_OK;
}

static int palette_hit(const Gv3VeSpec *spec, u32 r, u32 g, u32 bl)
{
    u32 i;
    for (i = 0; i < spec->npal; i++) {
        if (near_rgb(r, g, bl, spec->pal_r[i], spec->pal_g[i], spec->pal_b[i], spec->pal_tol))
            return 1;
    }
    return 0;
}

static void locate_objects(const Gv3VeBuf *img, const Gv3VeSpec *spec, Gv3VeScore *sc)
{
    u32 oi, x, y, r, g, bl;
    u64 sx, sy;
    for (oi = 0; oi < spec->nobj; oi++) {
        sc->found[oi] = 0;
        sc->cover[oi] = 0;
        sc->cx[oi] = 0;
        sc->cy[oi] = 0;
        sc->xmin[oi] = (i64)img->w;
        sc->ymin[oi] = (i64)img->h;
        sc->xmax[oi] = -1;
        sc->ymax[oi] = -1;
        sx = 0;
        sy = 0;
        for (y = 0; y < img->h; y++) {
            for (x = 0; x < img->w; x++) {
                if (!pix_get(img, x, y, &r, &g, &bl))
                    continue;
                if (!near_rgb(r, g, bl, spec->obj[oi].r, spec->obj[oi].g, spec->obj[oi].b,
                              spec->obj[oi].tol))
                    continue;
                sc->cover[oi]++;
                sx += (u64)x;
                sy += (u64)y;
                if ((i64)x < sc->xmin[oi])
                    sc->xmin[oi] = (i64)x;
                if ((i64)y < sc->ymin[oi])
                    sc->ymin[oi] = (i64)y;
                if ((i64)x > sc->xmax[oi])
                    sc->xmax[oi] = (i64)x;
                if ((i64)y > sc->ymax[oi])
                    sc->ymax[oi] = (i64)y;
            }
        }
        if (sc->cover[oi] >= spec->obj[oi].min_cover) {
            sc->found[oi] = 1;
            sc->cx[oi] = (i64)(sx / (u64)sc->cover[oi]);
            sc->cy[oi] = (i64)(sy / (u64)sc->cover[oi]);
        }
    }
}

static int x_overlap(const Gv3VeScore *sc, u32 a, u32 b)
{
    return sc->xmin[a] <= sc->xmax[b] && sc->xmin[b] <= sc->xmax[a];
}

static int y_overlap(const Gv3VeScore *sc, u32 a, u32 b)
{
    return sc->ymin[a] <= sc->ymax[b] && sc->ymin[b] <= sc->ymax[a];
}

static int rel_holds(const Gv3VeBuf *img, const Gv3VeSpec *spec, const Gv3VeScore *sc, u32 ri)
{
    u32 a, b, kind;
    i64 mid_x, mid_y, slack_x, slack_y, dx, dy;
    kind = spec->rel[ri].kind;
    a = spec->rel[ri].a;
    b = spec->rel[ri].b;
    if (kind == GV3_VE_REL_CENTER) {
        if (a >= spec->nobj || !sc->found[a])
            return 0;
        mid_x = (i64)img->w / 2;
        mid_y = (i64)img->h / 2;
        slack_x = (i64)img->w / 5;
        slack_y = (i64)img->h / 5;
        if (slack_x < 2)
            slack_x = 2;
        if (slack_y < 2)
            slack_y = 2;
        dx = sc->cx[a] - mid_x;
        dy = sc->cy[a] - mid_y;
        if (dx < 0)
            dx = -dx;
        if (dy < 0)
            dy = -dy;
        return dx <= slack_x && dy <= slack_y;
    }
    if (a >= spec->nobj || b >= spec->nobj || !sc->found[a] || !sc->found[b])
        return 0;
    if (kind == GV3_VE_REL_LEFT_OF)
        return sc->xmax[a] < sc->xmin[b];
    if (kind == GV3_VE_REL_RIGHT_OF)
        return sc->xmax[b] < sc->xmin[a];
    if (kind == GV3_VE_REL_ABOVE)
        return sc->ymax[a] < sc->ymin[b];
    if (kind == GV3_VE_REL_BELOW)
        return sc->ymax[b] < sc->ymin[a];
    if (kind == GV3_VE_REL_INSIDE)
        return sc->xmin[a] >= sc->xmin[b] && sc->ymin[a] >= sc->ymin[b] && sc->xmax[a] <= sc->xmax[b] &&
               sc->ymax[a] <= sc->ymax[b];
    if (kind == GV3_VE_REL_ON) {
        i64 gap = sc->ymin[b] - sc->ymax[a];
        if (gap < 0)
            gap = -gap;
        return x_overlap(sc, a, b) && gap <= 2 && sc->cy[a] <= sc->cy[b];
    }
    if (kind == GV3_VE_REL_BESIDE)
        return y_overlap(sc, a, b) && (sc->xmax[a] < sc->xmin[b] || sc->xmax[b] < sc->xmin[a]);
    return 0;
}

static int bytes_identical(const Gv3VeBuf *a, const Gv3VeBuf *b)
{
    u32 i;
    if (!buf_ok(a) || !buf_ok(b))
        return 0;
    if (a->bytes != b->bytes || a->w != b->w || a->h != b->h)
        return 0;
    for (i = 0; i < a->bytes; i++) {
        if (a->px[i] != b->px[i])
            return 0;
    }
    return 1;
}

static u32 orig_diff_pct(const Gv3VeBuf *img, const Gv3VeBuf *ref)
{
    u32 i, n, diff;
    if (!buf_ok(img) || !buf_ok(ref) || img->w != ref->w || img->h != ref->h)
        return 0;
    n = img->w * img->h;
    if (!n)
        return 0;
    diff = 0;
    for (i = 0; i < n; i++) {
        u32 o = i * 3u;
        if (img->px[o] != ref->px[o] || img->px[o + 1u] != ref->px[o + 1u] ||
            img->px[o + 2u] != ref->px[o + 2u])
            diff++;
    }
    return (diff * 100u) / n;
}

int gv3_ve_eval(const Gv3VeBuf *img, const Gv3VeSpec *spec, const Gv3VeBuf *ref, Gv3VeScore *out)
{
    u32 x, y, r, g, bl, hit, total, neigh, dsum, yv, yr, yd;
    u32 pal_ok, spat_hits, spat_need, i;
    if (!out)
        return GV3_VE_INVALID;
    ve_zero(out, sizeof *out);
    out->luma_min = 255u;
    if (!img)
        return score_fail(out, GV3_VE_MISSING, "missing image buffer");
    if (!buf_ok(img)) {
        if (img && img->px && img->bytes && img->w && img->h) {
            u32 pixels, bytes;
            if (ve_mul_ok(img->w, img->h, &pixels) && ve_mul_ok(pixels, GV3_VE_BPP_RGB, &bytes) &&
                img->bytes != bytes)
                return score_fail(out, GV3_VE_MISMATCH, "image byte size mismatch");
        }
        return score_fail(out, GV3_VE_INVALID, "invalid image buffer");
    }
    if (!spec_ok(spec))
        return score_fail(out, GV3_VE_INVALID, "invalid visual spec");
    out->img_w = img->w;
    out->img_h = img->h;
    if (img->w != spec->expect_w || img->h != spec->expect_h)
        return score_fail(out, GV3_VE_MISMATCH, "dimension mismatch versus spec");
    out->dim_score = 100u;
    if (gv3_ve_fnv64(img, &out->img_fnv) != GV3_VE_OK)
        return score_fail(out, GV3_VE_INVALID, "image fingerprint failed");

    hit = 0;
    total = img->w * img->h;
    neigh = 0;
    dsum = 0;
    for (y = 0; y < img->h; y++) {
        for (x = 0; x < img->w; x++) {
            if (!pix_get(img, x, y, &r, &g, &bl))
                return score_fail(out, GV3_VE_INVALID, "pixel read failed");
            if (palette_hit(spec, r, g, bl))
                hit++;
            yv = ve_luma(r, g, bl);
            if (yv < out->luma_min)
                out->luma_min = yv;
            if (yv > out->luma_max)
                out->luma_max = yv;
            if (x + 1u < img->w) {
                u32 rr, gg, bb;
                if (!pix_get(img, x + 1u, y, &rr, &gg, &bb))
                    return score_fail(out, GV3_VE_INVALID, "pixel read failed");
                yr = ve_luma(rr, gg, bb);
                dsum += ve_absdiff(yv, yr);
                neigh++;
            }
            if (y + 1u < img->h) {
                u32 rr, gg, bb;
                if (!pix_get(img, x, y + 1u, &rr, &gg, &bb))
                    return score_fail(out, GV3_VE_INVALID, "pixel read failed");
                yd = ve_luma(rr, gg, bb);
                dsum += ve_absdiff(yv, yd);
                neigh++;
            }
        }
    }
    out->pal_hit_pct = total ? (hit * 100u) / total : 0;
    out->palette_score = out->pal_hit_pct;
    out->contrast = out->luma_max - out->luma_min;
    if (spec->min_contrast == 0)
        out->contrast_score = 100u;
    else if (out->contrast >= spec->min_contrast)
        out->contrast_score = 100u;
    else
        out->contrast_score = (out->contrast * 100u) / spec->min_contrast;
    out->detail = neigh ? (dsum / neigh) : 0;
    if (spec->min_detail == 0)
        out->detail_score = 100u;
    else if (out->detail >= spec->min_detail)
        out->detail_score = 100u;
    else
        out->detail_score = (out->detail * 100u) / spec->min_detail;

    locate_objects(img, spec, out);
    spat_hits = 0;
    spat_need = spec->nrel;
    for (i = 0; i < spec->nobj; i++) {
        spat_need++;
        if (out->found[i])
            spat_hits++;
    }
    for (i = 0; i < spec->nrel; i++) {
        out->rel_hit[i] = rel_holds(img, spec, out, i) ? 1u : 0u;
        if (out->rel_hit[i])
            spat_hits++;
    }
    if (!spat_need)
        out->spatial_score = 100u;
    else
        out->spatial_score = (spat_hits * 100u) / spat_need;

    if (ref) {
        if (!buf_ok(ref))
            return score_fail(out, GV3_VE_INVALID, "invalid reference buffer");
        if (ref->w != img->w || ref->h != img->h)
            return score_fail(out, GV3_VE_MISMATCH, "reference size mismatch");
        if (gv3_ve_fnv64(ref, &out->ref_fnv) != GV3_VE_OK)
            return score_fail(out, GV3_VE_INVALID, "reference fingerprint failed");
        if (bytes_identical(img, ref)) {
            out->identical_copy = 1;
            out->orig_diff_pct = 0;
            out->originality_score = 0;
            out->engineering_score = (out->dim_score + out->palette_score + out->spatial_score +
                                      out->contrast_score + out->detail_score + out->originality_score) /
                                     6u;
            return score_fail(out, GV3_VE_COPY, "byte-identical copy of reference");
        }
        out->orig_diff_pct = orig_diff_pct(img, ref);
        out->originality_score = out->orig_diff_pct;
    } else if (spec->require_original) {
        return score_fail(out, GV3_VE_MISSING, "missing originality reference");
    } else {
        out->orig_diff_pct = 100u;
        out->originality_score = 100u;
    }

    out->engineering_score = (out->dim_score + out->palette_score + out->spatial_score +
                              out->contrast_score + out->detail_score + out->originality_score) /
                             6u;

    pal_ok = out->pal_hit_pct >= spec->min_pal_hit;
    if (!pal_ok)
        return score_fail(out, GV3_VE_REJECT, "palette adherence below gate");
    if (out->contrast < spec->min_contrast)
        return score_fail(out, GV3_VE_REJECT, "contrast proxy below gate");
    if (out->detail < spec->min_detail)
        return score_fail(out, GV3_VE_REJECT, "detail proxy below gate");
    if (out->spatial_score < 100u)
        return score_fail(out, GV3_VE_REJECT, "spatial relation check failed");
    if (spec->require_original && out->orig_diff_pct < spec->min_orig_diff)
        return score_fail(out, GV3_VE_REJECT, "originality below gate versus reference");

    out->accepted = 1;
    out->status = GV3_VE_OK;
    ve_puts(out->reason, GV3_VE_REASON, "independent proxy checks passed");
    return GV3_VE_OK;
}

int gv3_ve_eval_files(const char *img_path, const Gv3VeSpec *spec, const char *ref_path, Gv3VeScore *out)
{
    Gv3VeBuf img, ref;
    int rc, erc;
    u32 have_ref = 0;
    if (!out)
        return GV3_VE_INVALID;
    ve_zero(out, sizeof *out);
    gv3_ve_buf_clear(&img);
    gv3_ve_buf_clear(&ref);
    if (!img_path || !img_path[0])
        return score_fail(out, GV3_VE_MISSING, "missing image path");
    rc = gv3_ve_load_file(img_path, &img);
    if (rc != GV3_VE_OK) {
        if (rc == GV3_VE_MISSING)
            return score_fail(out, GV3_VE_MISSING, "missing image file");
        if (rc == GV3_VE_UNSUPPORTED)
            return score_fail(out, GV3_VE_UNSUPPORTED, "unsupported image format");
        if (rc == GV3_VE_CAPACITY)
            return score_fail(out, GV3_VE_CAPACITY, "image exceeds capacity");
        return score_fail(out, rc, "image load failed");
    }
    if (ref_path && ref_path[0]) {
        rc = gv3_ve_load_file(ref_path, &ref);
        if (rc != GV3_VE_OK) {
            gv3_ve_buf_destroy(&img);
            if (rc == GV3_VE_MISSING)
                return score_fail(out, GV3_VE_MISSING, "missing reference file");
            if (rc == GV3_VE_UNSUPPORTED)
                return score_fail(out, GV3_VE_UNSUPPORTED, "unsupported reference format");
            return score_fail(out, rc, "reference load failed");
        }
        have_ref = 1;
    }
    erc = gv3_ve_eval(&img, spec, have_ref ? &ref : 0, out);
    gv3_ve_buf_destroy(&img);
    if (have_ref)
        gv3_ve_buf_destroy(&ref);
    return erc;
}

int gv3_ve_score_creature_ride(const Gv3VeBuf *img, Gv3VeScore *out)
{
    u32 x, y, pink = 0, neck = 0, dark = 0;
    u32 pink_cy = 0;
    if (!out)
        return GV3_VE_INVALID;
    ve_zero(out, sizeof *out);
    if (!buf_ok(img))
        return score_fail(out, GV3_VE_INVALID, "creature raster missing");
    out->img_w = img->w;
    out->img_h = img->h;
    for (y = 0; y < img->h; y++) {
        for (x = 0; x < img->w; x++) {
            u32 r, g, b;
            if (!pix_get(img, x, y, &r, &g, &b))
                return score_fail(out, GV3_VE_INVALID, "creature pixel read failed");
            if (r >= 180u && g >= 40u && g <= 170u && b >= 70u && b <= 190u && r > g && r > b) {
                pink++;
                pink_cy += y;
                if (y < img->h / 2u)
                    neck++;
            }
            if (r < 70u && g < 70u && b < 70u)
                dark++;
        }
    }
    out->cover[0] = pink;
    out->cover[1] = neck;
    out->cover[2] = dark;
    out->found[0] = pink >= 80u ? 1u : 0u;
    out->found[1] = neck >= 12u ? 1u : 0u;
    out->found[2] = dark >= 60u ? 1u : 0u;
    if (pink)
        out->cy[0] = (i64)(pink_cy / pink);
    out->spatial_score = (pink && out->cy[0] < (i64)(img->h * 3u / 4u)) ? 100u : 0u;
    out->detail = neck;
    out->contrast = dark;
    out->engineering_score = (out->found[0] ? 25u : 0u) + (out->found[1] ? 25u : 0u) +
                             (out->found[2] ? 25u : 0u) + (out->spatial_score ? 25u : 0u);
    if (pink >= 80u && neck < pink / 10u && out->spatial_score == 0u)
        return score_fail(out, GV3_VE_REJECT, "creature mass is not flamingo-like");
    if (out->engineering_score < 75u)
        return score_fail(out, GV3_VE_REJECT, "creature ride proxies below gate");
    out->accepted = 1;
    out->status = GV3_VE_OK;
    ve_puts(out->reason, GV3_VE_REASON, "creature ride raster proxies passed");
    return GV3_VE_OK;
}
