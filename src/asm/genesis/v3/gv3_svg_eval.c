/* Independent SVG/HTML and raster scoring for flamingo-on-bicycle scenes.
   Kernel32 only, no CRT. Rectangle drawings fail closed.
*/
#include "gv3_svg_eval.h"

static void ev_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 ev_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char ev_low(int c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return (char)c;
}

static int ev_contains_i(const char *hay, const char *needle)
{
    u32 i, j, hn, nn;
    if (!hay || !needle || !needle[0])
        return 0;
    hn = ev_len(hay);
    nn = ev_len(needle);
    if (nn > hn)
        return 0;
    for (i = 0; i + nn <= hn; i++) {
        for (j = 0; j < nn; j++) {
            if (ev_low(hay[i + j]) != ev_low(needle[j]))
                break;
        }
        if (j == nn)
            return 1;
    }
    return 0;
}

static void ev_puts(char *dst, u32 cap, const char *s)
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

static int ev_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static int markup_well_formed(const char *s)
{
    char stack[32][24];
    u32 sp = 0, i = 0, n;
    if (!s || !s[0])
        return 0;
    n = ev_len(s);
    while (i < n) {
        if (s[i] != '<') {
            i++;
            continue;
        }
        if (i + 1u < n && (s[i + 1u] == '!' || s[i + 1u] == '?')) {
            while (i < n && s[i] != '>')
                i++;
            if (i < n)
                i++;
            continue;
        }
        {
            int closing = 0, self = 0;
            char name[24];
            u32 nn = 0;
            i++;
            if (i < n && s[i] == '/') {
                closing = 1;
                i++;
            }
            while (i < n && ev_space(s[i]))
                i++;
            while (i < n && ((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z') ||
                             (s[i] >= '0' && s[i] <= '9') || s[i] == ':' || s[i] == '_')) {
                if (nn + 1u < 24)
                    name[nn++] = ev_low(s[i]);
                i++;
            }
            name[nn] = 0;
            while (i < n && s[i] != '>') {
                if (s[i] == '/' && i + 1u < n && s[i + 1u] == '>')
                    self = 1;
                i++;
            }
            if (i < n && s[i] == '>')
                i++;
            if (!nn)
                return 0;
            if (self)
                continue;
            if (!closing) {
                u32 k;
                if (sp >= 32)
                    return 0;
                for (k = 0; k < nn; k++)
                    stack[sp][k] = name[k];
                stack[sp][nn] = 0;
                sp++;
            } else {
                u32 k, eq = 1;
                if (!sp)
                    return 0;
                sp--;
                for (k = 0; name[k] || stack[sp][k]; k++) {
                    if (name[k] != stack[sp][k])
                        eq = 0;
                }
                if (!eq)
                    return 0;
            }
        }
    }
    return sp == 0;
}

static int read_all(const char *path, char *out, u32 cap, u32 *n_out)
{
    HANDLE h;
    DWORD sz, got = 0, hi = 0;
    if (!path || !out || cap < 2)
        return GV3_SVGE_INVALID;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_SVGE_MISSING;
    sz = GetFileSize(h, &hi);
    if (sz == INVALID_FILE_SIZE || hi || sz + 1u > cap) {
        CloseHandle(h);
        return GV3_SVGE_CAPACITY;
    }
    if (!ReadFile(h, out, sz, &got, 0) || got != sz) {
        CloseHandle(h);
        return GV3_SVGE_INVALID;
    }
    CloseHandle(h);
    out[sz] = 0;
    if (n_out)
        *n_out = sz;
    return GV3_SVGE_OK;
}

static int is_pink(u32 r, u32 g, u32 b)
{
    return r >= 180u && g >= 40u && g <= 170u && b >= 70u && b <= 190u && r > g && r > b;
}

static int is_dark(u32 r, u32 g, u32 b)
{
    return r < 70u && g < 70u && b < 70u;
}

static void pix(const u8 *rgb, u32 w, u32 x, u32 y, u32 *r, u32 *g, u32 *b)
{
    u32 i = (y * w + x) * 3u;
    *r = rgb[i];
    *g = rgb[i + 1u];
    *b = rgb[i + 2u];
}

static u32 ring_score(const u8 *rgb, u32 w, u32 h, u32 cx, u32 cy, u32 rad)
{
    u32 hits = 0, tot = 0, a;
    if (rad < 8)
        return 0;
    for (a = 0; a < 36u; a++) {
        /* 10-degree-ish integer samples via 36 steps on a diamond-ish circle */
        i64 x = (i64)cx;
        i64 y = (i64)cy;
        u32 r, g, b;
        if (a < 9u) {
            x += (i64)rad - (i64)a * (i64)rad / 9;
            y -= (i64)a * (i64)rad / 9;
        } else if (a < 18u) {
            x -= (i64)(a - 9u) * (i64)rad / 9;
            y -= (i64)rad - (i64)(a - 9u) * (i64)rad / 9;
        } else if (a < 27u) {
            x -= (i64)rad - (i64)(a - 18u) * (i64)rad / 9;
            y += (i64)(a - 18u) * (i64)rad / 9;
        } else {
            x += (i64)(a - 27u) * (i64)rad / 9;
            y += (i64)rad - (i64)(a - 27u) * (i64)rad / 9;
        }
        if (x < 0 || y < 0 || x >= (i64)w || y >= (i64)h)
            continue;
        pix(rgb, w, (u32)x, (u32)y, &r, &g, &b);
        tot++;
        if (is_dark(r, g, b))
            hits++;
    }
    if (!tot)
        return 0;
    return (hits * 100u) / tot;
}

int gv3_svg_eval_markup(const char *svg, const char *html, Gv3SvgScore *out)
{
    u32 wheels = 0, pedals = 0;
    if (!out)
        return GV3_SVGE_INVALID;
    if (!svg || !svg[0]) {
        out->status = GV3_SVGE_MISSING;
        ev_puts(out->reason, 96, "missing svg markup");
        return GV3_SVGE_MISSING;
    }
    out->well_formed = markup_well_formed(svg) ? 1u : 0u;
    if (html && html[0])
        out->well_formed = out->well_formed && markup_well_formed(html) && ev_contains_i(html, "<svg");
    if (!out->well_formed) {
        out->status = GV3_SVGE_MALFORMED;
        ev_puts(out->reason, 96, "svg/html is not well-formed");
        return GV3_SVGE_MALFORMED;
    }
    out->named_flamingo = (ev_contains_i(svg, "id=\"flamingo\"") || ev_contains_i(svg, "flamingo_body") ||
                           ev_contains_i(svg, "class=\"flamingo"))
                              ? 1u
                              : 0u;
    out->named_bicycle = (ev_contains_i(svg, "id=\"bicycle\"") || ev_contains_i(svg, "class=\"bicycle\""))
                             ? 1u
                             : 0u;
    if (ev_contains_i(svg, "wheel_rear") || ev_contains_i(svg, "wheel-rear"))
        wheels++;
    if (ev_contains_i(svg, "wheel_front") || ev_contains_i(svg, "wheel-front"))
        wheels++;
    if (wheels < 2u && ev_contains_i(svg, "class=\"wheel\""))
        wheels = 2;
    out->named_wheels = wheels;
    if (ev_contains_i(svg, "pedal_left") || ev_contains_i(svg, "pedal-left"))
        pedals++;
    if (ev_contains_i(svg, "pedal_right") || ev_contains_i(svg, "pedal-right"))
        pedals++;
    if (!pedals && ev_contains_i(svg, "class=\"pedal\""))
        pedals = 1;
    out->named_pedals = pedals;
    if (!out->named_flamingo || !out->named_bicycle) {
        out->status = GV3_SVGE_REJECT;
        ev_puts(out->reason, 96, "missing flamingo-like or bicycle-like named parts");
        return GV3_SVGE_REJECT;
    }
    out->status = GV3_SVGE_OK;
    ev_puts(out->reason, 96, "markup named parts present");
    return GV3_SVGE_OK;
}

int gv3_svg_eval_raster(const u8 *rgb, u32 w, u32 h, Gv3SvgScore *out)
{
    u32 x, y, pink = 0, neck = 0, dark = 0;
    u32 minx = w, miny = h, maxx = 0, maxy = 0;
    u32 pink_cx = 0, pink_cy = 0;
    u32 best1 = 0, best2 = 0, c1x = 0, c1y = 0, c2x = 0, c2y = 0;
    u32 pedal = 0;
    if (!out)
        return GV3_SVGE_INVALID;
    if (!rgb || w < 32u || h < 32u || w > 512u || h > 512u) {
        out->status = GV3_SVGE_INVALID;
        ev_puts(out->reason, 96, "raster missing or out of bounds");
        return GV3_SVGE_INVALID;
    }
    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            u32 r, g, b;
            pix(rgb, w, x, y, &r, &g, &b);
            if (is_pink(r, g, b)) {
                pink++;
                pink_cx += x;
                pink_cy += y;
                if (x < minx)
                    minx = x;
                if (y < miny)
                    miny = y;
                if (x > maxx)
                    maxx = x;
                if (y > maxy)
                    maxy = y;
                if (y + 20u < h / 2u + 10u)
                    neck++;
            }
            if (is_dark(r, g, b))
                dark++;
        }
    }
    out->flamingo_pixels = pink;
    out->neck_pixels = neck;
    if (pink)
        {
            pink_cx /= pink;
            pink_cy /= pink;
        }
    {
        u32 cx, cy, rad;
        for (rad = 16; rad <= 34; rad += 2) {
            for (cy = rad + 2; cy + rad + 2 < h; cy += 2) {
                for (cx = rad + 2; cx + rad + 2 < w; cx += 2) {
                    u32 sc = ring_score(rgb, w, h, cx, cy, rad);
                    if (sc > best1) {
                        if (c1x && ((cx > c1x ? cx - c1x : c1x - cx) > 30u)) {
                            best2 = best1;
                            c2x = c1x;
                            c2y = c1y;
                        }
                        best1 = sc;
                        c1x = cx;
                        c1y = cy;
                    } else if (sc > best2 && c1x && ((cx > c1x ? cx - c1x : c1x - cx) > 40u)) {
                        best2 = sc;
                        c2x = cx;
                        c2y = cy;
                    }
                }
            }
        }
    }
    out->wheel_rings = 0;
    if (best1 >= 45u)
        out->wheel_rings++;
    if (best2 >= 40u)
        out->wheel_rings++;
    for (y = h / 2u; y < h; y++) {
        for (x = w / 4u; x < (w * 3u) / 4u; x++) {
            u32 r, g, b;
            pix(rgb, w, x, y, &r, &g, &b);
            if (is_dark(r, g, b) && y > 96u)
                pedal++;
        }
    }
    out->pedal_hits = pedal;
    out->riding_spatial = (pink && pink_cy + 8u < (c1y ? c1y : h * 3u / 4u) && pink_cx > w / 5u &&
                           pink_cx < (w * 4u) / 5u)
                              ? 1u
                              : 0u;
    {
        u32 bw = (maxx >= minx) ? (maxx - minx + 1u) : 0;
        u32 bh = (maxy >= miny) ? (maxy - miny + 1u) : 0;
        u32 area = bw * bh;
        u32 fill = area ? (pink * 100u) / area : 0;
        /* A filled rectangle has high bbox fill and little vertical neck rise. */
        out->rectangle_reject = (pink > 80u && fill >= 78u && neck < pink / 8u) ? 1u : 0u;
    }
    out->recognizable = 0;
    if (out->rectangle_reject) {
        out->status = GV3_SVGE_REJECT;
        ev_puts(out->reason, 96, "pink mass looks like a rectangle, not a flamingo");
        return GV3_SVGE_REJECT;
    }
    if (pink >= 120u && neck >= 20u && out->wheel_rings >= 2u && pedal >= 8u && out->riding_spatial &&
        dark >= 80u) {
        out->recognizable = 1;
        out->engineering_score = 70u + (out->wheel_rings * 5u) + (neck > 40u ? 10u : 0u);
        if (out->engineering_score > 95u)
            out->engineering_score = 95u;
        out->status = GV3_SVGE_OK;
        ev_puts(out->reason, 96, "raster proxies indicate flamingo, wheels, pedals, riding pose");
        return GV3_SVGE_OK;
    }
    out->status = GV3_SVGE_UNVERIFIED;
    out->engineering_score = (pink >= 80u ? 15u : 0u) + (neck >= 10u ? 10u : 0u) +
                             (out->wheel_rings * 15u) + (pedal >= 4u ? 10u : 0u) +
                             (out->riding_spatial ? 10u : 0u);
    ev_puts(out->reason, 96, "raster is not independently recognizable as flamingo on bicycle");
    return GV3_SVGE_UNVERIFIED;
}

int gv3_svg_eval_files(const char *svg_path, const char *html_path, const u8 *rgb, u32 w, u32 h,
                       Gv3SvgScore *out)
{
    char *svg;
    char *html;
    int rc, rr;
    Gv3SvgScore raster;
    if (!out)
        return GV3_SVGE_INVALID;
    ev_zero(out, sizeof *out);
    ev_zero(&raster, sizeof raster);
    svg = (char *)VirtualAlloc(0, 12288, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    html = (char *)VirtualAlloc(0, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!svg || !html) {
        if (svg)
            VirtualFree(svg, 0, MEM_RELEASE);
        if (html)
            VirtualFree(html, 0, MEM_RELEASE);
        out->status = GV3_SVGE_OOM;
        ev_puts(out->reason, 96, "markup buffers unavailable");
        return GV3_SVGE_OOM;
    }
    rc = read_all(svg_path, svg, 12288, 0);
    if (rc != GV3_SVGE_OK) {
        VirtualFree(svg, 0, MEM_RELEASE);
        VirtualFree(html, 0, MEM_RELEASE);
        out->status = rc;
        ev_puts(out->reason, 96, "unable to read svg");
        return rc;
    }
    html[0] = 0;
    if (html_path && html_path[0]) {
        rc = read_all(html_path, html, 16384, 0);
        if (rc != GV3_SVGE_OK) {
            VirtualFree(svg, 0, MEM_RELEASE);
            VirtualFree(html, 0, MEM_RELEASE);
            out->status = rc;
            ev_puts(out->reason, 96, "unable to read html");
            return rc;
        }
    }
    rc = gv3_svg_eval_markup(svg, html[0] ? html : 0, out);
    VirtualFree(svg, 0, MEM_RELEASE);
    VirtualFree(html, 0, MEM_RELEASE);
    if (rc != GV3_SVGE_OK)
        return rc;
    rr = gv3_svg_eval_raster(rgb, w, h, &raster);
    out->flamingo_pixels = raster.flamingo_pixels;
    out->neck_pixels = raster.neck_pixels;
    out->wheel_rings = raster.wheel_rings;
    out->pedal_hits = raster.pedal_hits;
    out->riding_spatial = raster.riding_spatial;
    out->rectangle_reject = raster.rectangle_reject;
    out->recognizable = raster.recognizable;
    out->engineering_score = raster.engineering_score;
    if (rr != GV3_SVGE_OK) {
        out->status = rr;
        ev_puts(out->reason, 96, raster.reason);
        return rr;
    }
    out->status = GV3_SVGE_OK;
    ev_puts(out->reason, 96, "markup and raster proxies passed");
    return GV3_SVGE_OK;
}
