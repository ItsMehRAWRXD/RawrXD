/* Bounded multimodal image raster, features and structural Q&A.
   Kernel32 only, no CRT. Integer proxies only. Not photorealistic.
*/
#include "gv3_mm_image.h"

static void img_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void img_copy(void *d, const void *s, u64 n)
{
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    while (n--)
        *a++ = *b++;
}

static int img_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (!out || v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static int img_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static u32 img_luma(u32 r, u32 g, u32 b)
{
    return (77u * r + 150u * g + 29u * b) >> 8;
}

static int img_color_ok(u32 r, u32 g, u32 b)
{
    return r <= 255u && g <= 255u && b <= 255u;
}

static int img_is_red(u32 r, u32 g, u32 b)
{
    return r >= 180u && g <= 80u && b <= 80u;
}

static int img_is_blue(u32 r, u32 g, u32 b)
{
    return b >= 180u && r <= 80u && g <= 80u;
}

static int img_is_dark(u32 r, u32 g, u32 b)
{
    return img_luma(r, g, b) <= 40u;
}

static int raster_ok(const Gv3MmRaster *r)
{
    u32 pixels, bytes;
    if (!r || !r->px || !r->w || !r->h)
        return 0;
    if (r->w > GV3_MM_IMG_MAX_DIM || r->h > GV3_MM_IMG_MAX_DIM)
        return 0;
    if (r->bpp != GV3_MM_IMG_BPP_RGB)
        return 0;
    if (!img_mul_ok(r->w, r->h, &pixels) || pixels > GV3_MM_IMG_MAX_PIXELS)
        return 0;
    if (!img_mul_ok(pixels, 3u, &bytes) || bytes != r->bytes)
        return 0;
    return 1;
}

static u64 img_fnv_bytes(const u8 *p, u32 n)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    for (i = 0; i < n; i++) {
        h ^= (u64)p[i];
        h *= 1099511628211ull;
    }
    return h;
}

static int img_write_file(const char *path, const u8 *data, u32 n)
{
    HANDLE h;
    DWORD wrote;
    if (!path || !path[0] || !data || !n)
        return GV3_MM_IMG_INVALID;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_MM_IMG_MISSING;
    wrote = 0;
    if (!WriteFile(h, data, n, &wrote, 0) || wrote != n) {
        CloseHandle(h);
        return GV3_MM_IMG_INVALID;
    }
    CloseHandle(h);
    return GV3_MM_IMG_OK;
}

int gv3_mm_img_clear(Gv3MmRaster *r)
{
    if (!r)
        return GV3_MM_IMG_INVALID;
    img_zero(r, sizeof *r);
    return GV3_MM_IMG_OK;
}

int gv3_mm_img_create(Gv3MmRaster *r, u32 w, u32 h)
{
    u32 pixels, bytes;
    void *px;
    if (!r)
        return GV3_MM_IMG_INVALID;
    if (r->owned && r->px)
        gv3_mm_img_destroy(r);
    img_zero(r, sizeof *r);
    if (!w || !h)
        return GV3_MM_IMG_INVALID;
    if (w > GV3_MM_IMG_MAX_DIM || h > GV3_MM_IMG_MAX_DIM)
        return GV3_MM_IMG_CAPACITY;
    if (!img_mul_ok(w, h, &pixels) || pixels > GV3_MM_IMG_MAX_PIXELS)
        return GV3_MM_IMG_CAPACITY;
    if (!img_mul_ok(pixels, 3u, &bytes) || !bytes)
        return GV3_MM_IMG_CAPACITY;
    px = VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_MM_IMG_OOM;
    r->w = w;
    r->h = h;
    r->bpp = GV3_MM_IMG_BPP_RGB;
    r->bytes = bytes;
    r->px = (u8 *)px;
    r->owned = 1;
    img_zero(r->px, bytes);
    return GV3_MM_IMG_OK;
}

void gv3_mm_img_destroy(Gv3MmRaster *r)
{
    if (!r)
        return;
    if (r->owned && r->px)
        VirtualFree(r->px, 0, MEM_RELEASE);
    img_zero(r, sizeof *r);
}

int gv3_mm_img_bind(Gv3MmRaster *r, u8 *px, u32 w, u32 h, u32 nbytes)
{
    u32 pixels, bytes;
    if (!r || !px)
        return GV3_MM_IMG_INVALID;
    if (r->owned && r->px)
        gv3_mm_img_destroy(r);
    img_zero(r, sizeof *r);
    if (!w || !h)
        return GV3_MM_IMG_INVALID;
    if (w > GV3_MM_IMG_MAX_DIM || h > GV3_MM_IMG_MAX_DIM)
        return GV3_MM_IMG_CAPACITY;
    if (!img_mul_ok(w, h, &pixels) || pixels > GV3_MM_IMG_MAX_PIXELS)
        return GV3_MM_IMG_CAPACITY;
    if (!img_mul_ok(pixels, 3u, &bytes) || bytes != nbytes)
        return GV3_MM_IMG_INVALID;
    r->w = w;
    r->h = h;
    r->bpp = GV3_MM_IMG_BPP_RGB;
    r->bytes = bytes;
    r->px = px;
    r->owned = 0;
    return GV3_MM_IMG_OK;
}

int gv3_mm_img_fill(Gv3MmRaster *r, u32 red, u32 green, u32 blue)
{
    u32 i, n;
    if (!raster_ok(r) || !img_color_ok(red, green, blue))
        return GV3_MM_IMG_INVALID;
    n = r->w * r->h;
    for (i = 0; i < n; i++) {
        r->px[i * 3u] = (u8)red;
        r->px[i * 3u + 1u] = (u8)green;
        r->px[i * 3u + 2u] = (u8)blue;
    }
    return GV3_MM_IMG_OK;
}

int gv3_mm_img_set(Gv3MmRaster *r, u32 x, u32 y, u32 red, u32 green, u32 blue)
{
    u32 i;
    if (!raster_ok(r) || x >= r->w || y >= r->h || !img_color_ok(red, green, blue))
        return GV3_MM_IMG_INVALID;
    i = (y * r->w + x) * 3u;
    r->px[i] = (u8)red;
    r->px[i + 1u] = (u8)green;
    r->px[i + 2u] = (u8)blue;
    return GV3_MM_IMG_OK;
}

int gv3_mm_img_get(const Gv3MmRaster *r, u32 x, u32 y, u32 *red, u32 *green, u32 *blue)
{
    u32 i;
    if (!raster_ok(r) || !red || !green || !blue || x >= r->w || y >= r->h)
        return GV3_MM_IMG_INVALID;
    i = (y * r->w + x) * 3u;
    *red = r->px[i];
    *green = r->px[i + 1u];
    *blue = r->px[i + 2u];
    return GV3_MM_IMG_OK;
}

int gv3_mm_img_fnv64(const Gv3MmRaster *r, u64 *out)
{
    if (!out)
        return GV3_MM_IMG_INVALID;
    *out = 0;
    if (!raster_ok(r))
        return GV3_MM_IMG_INVALID;
    *out = img_fnv_bytes(r->px, r->bytes);
    return GV3_MM_IMG_OK;
}

static int img_rect(Gv3MmRaster *r, u32 x0, u32 y0, u32 x1, u32 y1, u32 red, u32 green, u32 blue)
{
    u32 x, y;
    if (!raster_ok(r) || x0 > x1 || y0 > y1 || x1 >= r->w || y1 >= r->h)
        return GV3_MM_IMG_INVALID;
    for (y = y0; y <= y1; y++) {
        for (x = x0; x <= x1; x++) {
            if (gv3_mm_img_set(r, x, y, red, green, blue) != GV3_MM_IMG_OK)
                return GV3_MM_IMG_INVALID;
        }
    }
    return GV3_MM_IMG_OK;
}

int gv3_mm_img_synth_two_blobs(Gv3MmRaster *r, u32 w, u32 h)
{
    int rc;
    u32 rx0, rx1, bx0, bx1, y0, y1;
    rc = gv3_mm_img_create(r, w, h);
    if (rc != GV3_MM_IMG_OK)
        return rc;
    if (w < 24u || h < 16u) {
        gv3_mm_img_destroy(r);
        return GV3_MM_IMG_INVALID;
    }
    rc = gv3_mm_img_fill(r, 16u, 16u, 24u);
    if (rc != GV3_MM_IMG_OK) {
        gv3_mm_img_destroy(r);
        return rc;
    }
    rx0 = 4u;
    rx1 = 11u;
    bx0 = w - 12u;
    bx1 = w - 5u;
    y0 = (h / 2u) - 4u;
    y1 = (h / 2u) + 3u;
    if (rx1 >= bx0 || y1 >= h) {
        gv3_mm_img_destroy(r);
        return GV3_MM_IMG_INVALID;
    }
    rc = img_rect(r, rx0, y0, rx1, y1, 220u, 32u, 32u);
    if (rc != GV3_MM_IMG_OK) {
        gv3_mm_img_destroy(r);
        return rc;
    }
    rc = img_rect(r, bx0, y0, bx1, y1, 32u, 32u, 220u);
    if (rc != GV3_MM_IMG_OK) {
        gv3_mm_img_destroy(r);
        return rc;
    }
    return GV3_MM_IMG_OK;
}

static int ppm_skip(const u8 *in, u32 n, u32 *i)
{
    if (!in || !i)
        return 0;
    while (*i < n) {
        if (img_space(in[*i])) {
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
        if (v > 4096u)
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

int gv3_mm_img_load_ppm_mem(const u8 *in, u32 n, Gv3MmRaster *out)
{
    u32 i, w, h, maxv, pixels, bytes;
    int rc;
    if (!out)
        return GV3_MM_IMG_INVALID;
    if (out->owned && out->px)
        gv3_mm_img_destroy(out);
    img_zero(out, sizeof *out);
    if (!in || n < 8u)
        return GV3_MM_IMG_INVALID;
    if (in[0] != 'P' || in[1] != '6')
        return GV3_MM_IMG_UNSUPPORTED;
    i = 2;
    if (!ppm_u32(in, n, &i, &w) || !ppm_u32(in, n, &i, &h) || !ppm_u32(in, n, &i, &maxv))
        return GV3_MM_IMG_INVALID;
    if (i >= n || !img_space(in[i]))
        return GV3_MM_IMG_INVALID;
    i++;
    if (maxv != 255u)
        return GV3_MM_IMG_UNSUPPORTED;
    if (!w || !h)
        return GV3_MM_IMG_INVALID;
    if (w > GV3_MM_IMG_MAX_DIM || h > GV3_MM_IMG_MAX_DIM)
        return GV3_MM_IMG_CAPACITY;
    if (!img_mul_ok(w, h, &pixels) || pixels > GV3_MM_IMG_MAX_PIXELS)
        return GV3_MM_IMG_CAPACITY;
    if (!img_mul_ok(pixels, 3u, &bytes) || !bytes)
        return GV3_MM_IMG_CAPACITY;
    if (i + bytes > n)
        return GV3_MM_IMG_INVALID;
    rc = gv3_mm_img_create(out, w, h);
    if (rc != GV3_MM_IMG_OK)
        return rc;
    img_copy(out->px, in + i, bytes);
    return GV3_MM_IMG_OK;
}

int gv3_mm_img_load_ppm_file(const char *path, Gv3MmRaster *out)
{
    HANDLE h;
    DWORD sz, got, hi;
    u8 *mem;
    int rc;
    if (!out)
        return GV3_MM_IMG_INVALID;
    if (out->owned && out->px)
        gv3_mm_img_destroy(out);
    img_zero(out, sizeof *out);
    if (!path || !path[0])
        return GV3_MM_IMG_INVALID;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_MM_IMG_MISSING;
    hi = 0;
    sz = GetFileSize(h, &hi);
    if (sz == INVALID_FILE_SIZE || hi != 0) {
        CloseHandle(h);
        return GV3_MM_IMG_INVALID;
    }
    if (!sz) {
        CloseHandle(h);
        return GV3_MM_IMG_INVALID;
    }
    if (sz > GV3_MM_IMG_MAX_FILE) {
        CloseHandle(h);
        return GV3_MM_IMG_CAPACITY;
    }
    mem = (u8 *)VirtualAlloc(0, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        CloseHandle(h);
        return GV3_MM_IMG_OOM;
    }
    got = 0;
    if (!ReadFile(h, mem, sz, &got, 0) || got != sz) {
        VirtualFree(mem, 0, MEM_RELEASE);
        CloseHandle(h);
        return GV3_MM_IMG_INVALID;
    }
    CloseHandle(h);
    rc = gv3_mm_img_load_ppm_mem(mem, sz, out);
    VirtualFree(mem, 0, MEM_RELEASE);
    return rc;
}

static u32 img_put_u32(char *dst, u32 cap, u32 v)
{
    char tmp[12];
    u32 n = 0, i;
    if (!dst || !cap)
        return 0;
    if (v == 0) {
        dst[0] = '0';
        if (cap > 1u)
            dst[1] = 0;
        return 1;
    }
    while (v && n < 11u) {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    if (n >= cap)
        return 0;
    for (i = 0; i < n; i++)
        dst[i] = tmp[n - 1u - i];
    dst[n] = 0;
    return n;
}

int gv3_mm_img_save_ppm_file(const Gv3MmRaster *r, const char *path)
{
    char hdr[64];
    u32 n = 0, k;
    u8 *mem;
    u32 total;
    int rc;
    if (!raster_ok(r) || !path || !path[0])
        return GV3_MM_IMG_INVALID;
    hdr[n++] = 'P';
    hdr[n++] = '6';
    hdr[n++] = '\n';
    k = img_put_u32(hdr + n, 64u - n, r->w);
    if (!k)
        return GV3_MM_IMG_INVALID;
    n += k;
    hdr[n++] = ' ';
    k = img_put_u32(hdr + n, 64u - n, r->h);
    if (!k)
        return GV3_MM_IMG_INVALID;
    n += k;
    hdr[n++] = '\n';
    hdr[n++] = '2';
    hdr[n++] = '5';
    hdr[n++] = '5';
    hdr[n++] = '\n';
    total = n + r->bytes;
    mem = (u8 *)VirtualAlloc(0, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem)
        return GV3_MM_IMG_OOM;
    img_copy(mem, hdr, n);
    img_copy(mem + n, r->px, r->bytes);
    rc = img_write_file(path, mem, total);
    VirtualFree(mem, 0, MEM_RELEASE);
    return rc;
}

int gv3_mm_img_extract(const Gv3MmRaster *r, Gv3MmImgFeat *feat)
{
    u32 x, y, n, red, green, blue, luma;
    u64 sr, sg, sb, rcx, rcy, bcx, bcy;
    if (!feat)
        return GV3_MM_IMG_INVALID;
    img_zero(feat, sizeof *feat);
    if (!raster_ok(r))
        return GV3_MM_IMG_INVALID;
    n = r->w * r->h;
    sr = sg = sb = 0;
    rcx = rcy = bcx = bcy = 0;
    feat->luma_min = 255u;
    feat->red_xmin = r->w;
    feat->red_ymin = r->h;
    feat->blue_xmin = r->w;
    feat->blue_ymin = r->h;
    for (y = 0; y < r->h; y++) {
        for (x = 0; x < r->w; x++) {
            if (gv3_mm_img_get(r, x, y, &red, &green, &blue) != GV3_MM_IMG_OK)
                return GV3_MM_IMG_INVALID;
            sr += red;
            sg += green;
            sb += blue;
            luma = img_luma(red, green, blue);
            if (luma < feat->luma_min)
                feat->luma_min = luma;
            if (luma > feat->luma_max)
                feat->luma_max = luma;
            if (img_is_dark(red, green, blue))
                feat->n_dark++;
            if (img_is_red(red, green, blue)) {
                feat->n_red++;
                rcx += x;
                rcy += y;
                if (x < feat->red_xmin)
                    feat->red_xmin = x;
                if (y < feat->red_ymin)
                    feat->red_ymin = y;
                if (x > feat->red_xmax)
                    feat->red_xmax = x;
                if (y > feat->red_ymax)
                    feat->red_ymax = y;
            }
            if (img_is_blue(red, green, blue)) {
                feat->n_blue++;
                bcx += x;
                bcy += y;
                if (x < feat->blue_xmin)
                    feat->blue_xmin = x;
                if (y < feat->blue_ymin)
                    feat->blue_ymin = y;
                if (x > feat->blue_xmax)
                    feat->blue_xmax = x;
                if (y > feat->blue_ymax)
                    feat->blue_ymax = y;
            }
        }
    }
    feat->w = r->w;
    feat->h = r->h;
    feat->mean_r = (u32)(sr / n);
    feat->mean_g = (u32)(sg / n);
    feat->mean_b = (u32)(sb / n);
    feat->contrast = feat->luma_max - feat->luma_min;
    if (feat->n_red) {
        feat->red_found = 1;
        feat->red_cx = (i64)(rcx / feat->n_red);
        feat->red_cy = (i64)(rcy / feat->n_red);
    }
    if (feat->n_blue) {
        feat->blue_found = 1;
        feat->blue_cx = (i64)(bcx / feat->n_blue);
        feat->blue_cy = (i64)(bcy / feat->n_blue);
    }
    feat->fnv = img_fnv_bytes(r->px, r->bytes);
    return GV3_MM_IMG_OK;
}

int gv3_mm_img_ask(const Gv3MmImgFeat *feat, u32 qid, u32 *yes_out)
{
    if (!feat || !yes_out || !feat->w || !feat->h)
        return GV3_MM_IMG_INVALID;
    *yes_out = GV3_MM_IMG_ANS_NO;
    if (qid == GV3_MM_IMG_Q_HAS_RED) {
        *yes_out = feat->red_found ? GV3_MM_IMG_ANS_YES : GV3_MM_IMG_ANS_NO;
        return GV3_MM_IMG_OK;
    }
    if (qid == GV3_MM_IMG_Q_HAS_BLUE) {
        *yes_out = feat->blue_found ? GV3_MM_IMG_ANS_YES : GV3_MM_IMG_ANS_NO;
        return GV3_MM_IMG_OK;
    }
    if (qid == GV3_MM_IMG_Q_TWO_REGIONS) {
        *yes_out = (feat->red_found && feat->blue_found) ? GV3_MM_IMG_ANS_YES : GV3_MM_IMG_ANS_NO;
        return GV3_MM_IMG_OK;
    }
    if (qid == GV3_MM_IMG_Q_RED_LEFT_OF_BLUE) {
        if (!feat->red_found || !feat->blue_found)
            return GV3_MM_IMG_REJECT;
        *yes_out = (feat->red_cx < feat->blue_cx) ? GV3_MM_IMG_ANS_YES : GV3_MM_IMG_ANS_NO;
        return GV3_MM_IMG_OK;
    }
    return GV3_MM_IMG_UNSUPPORTED;
}

static void img_puts(char *dst, u32 cap, const char *s)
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

int gv3_mm_img_label(const Gv3MmImgFeat *feat, char *out, u32 cap)
{
    u32 yes = 0;
    int rc;
    if (!feat || !out || cap < 8u)
        return GV3_MM_IMG_INVALID;
    out[0] = 0;
    rc = gv3_mm_img_ask(feat, GV3_MM_IMG_Q_RED_LEFT_OF_BLUE, &yes);
    if (rc == GV3_MM_IMG_OK && yes == GV3_MM_IMG_ANS_YES) {
        img_puts(out, cap, "RED_LEFT_OF_BLUE");
        return GV3_MM_IMG_OK;
    }
    if (rc == GV3_MM_IMG_OK && yes == GV3_MM_IMG_ANS_NO) {
        img_puts(out, cap, "RED_NOT_LEFT_OF_BLUE");
        return GV3_MM_IMG_OK;
    }
    if (feat->red_found && !feat->blue_found) {
        img_puts(out, cap, "RED_ONLY");
        return GV3_MM_IMG_OK;
    }
    if (feat->blue_found && !feat->red_found) {
        img_puts(out, cap, "BLUE_ONLY");
        return GV3_MM_IMG_OK;
    }
    img_puts(out, cap, "NO_COLOR_REGIONS");
    return GV3_MM_IMG_OK;
}
