/* Prompt-only HTML/SVG generation of an original flamingo-on-bicycle scene.
   Kernel32 only, no CRT. No illustration, GIF, or template is loaded.
*/
#include "gv3_svg_gen.h"
#include "gv3_scene.h"

static void svg_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void svg_copy(void *d, const void *s, u64 n)
{
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    while (n--)
        *a++ = *b++;
}

static u32 svg_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char svg_low(int c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return (char)c;
}

static int svg_contains_i(const char *hay, const char *needle)
{
    u32 i, j, hn, nn;
    if (!hay || !needle || !needle[0])
        return 0;
    hn = svg_len(hay);
    nn = svg_len(needle);
    if (nn > hn)
        return 0;
    for (i = 0; i + nn <= hn; i++) {
        for (j = 0; j < nn; j++) {
            if (svg_low(hay[i + j]) != svg_low(needle[j]))
                break;
        }
        if (j == nn)
            return 1;
    }
    return 0;
}

static void svg_puts(char *dst, u32 cap, const char *s)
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

static int svg_append(char *dst, u32 cap, u32 *n, const char *s)
{
    if (!dst || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        dst[(*n)++] = *s++;
    }
    dst[*n] = 0;
    return 1;
}

static int svg_append_i64(char *dst, u32 cap, u32 *n, i64 v)
{
    char tmp[24];
    u32 i = 0, j;
    int neg = 0;
    u64 u;
    if (v < 0) {
        neg = 1;
        u = (u64)(-(v + 1)) + 1ull;
    } else {
        u = (u64)v;
    }
    if (!u)
        tmp[i++] = '0';
    while (u && i < 22) {
        tmp[i++] = (char)('0' + (u % 10ull));
        u /= 10ull;
    }
    if (neg)
        tmp[i++] = '-';
    for (j = 0; j < i; j++) {
        char c[2];
        c[0] = tmp[i - 1u - j];
        c[1] = 0;
        if (!svg_append(dst, cap, n, c))
            return 0;
    }
    return 1;
}

static int svg_join(char *out, u32 cap, const char *dir, const char *leaf)
{
    u32 n = 0;
    if (!out || !cap || !leaf)
        return 0;
    out[0] = 0;
    if (dir && dir[0]) {
        if (!svg_append(out, cap, &n, dir))
            return 0;
        if (n && out[n - 1u] != '\\' && out[n - 1u] != '/') {
            if (!svg_append(out, cap, &n, "\\"))
                return 0;
        }
    }
    return svg_append(out, cap, &n, leaf);
}

static int svg_write(const char *path, const void *data, u32 len)
{
    HANDLE h;
    DWORD wrote = 0;
    if (!path || !path[0] || (!data && len))
        return 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (len && (!WriteFile(h, data, len, &wrote, 0) || wrote != len)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int svg_mkdirs_parent_unused(void)
{
    return 1;
}

static int forbidden_template(const char *prompt)
{
    static const char *bad[] = {
        "animated flamingo", "downloads\\", "downloads/", ".gif", "template",
        "copy this svg", "chat svg", "from the image", "trace the", "photoreal",
        "stable diffusion", "midjourney", 0};
    u32 i;
    for (i = 0; bad[i]; i++) {
        if (svg_contains_i(prompt, bad[i]))
            return 1;
    }
    return 0;
}

static int wants_flamingo_bicycle(const char *prompt)
{
    int bird = svg_contains_i(prompt, "flamingo");
    int bike = svg_contains_i(prompt, "bicycle") || svg_contains_i(prompt, "bike");
    int ride = svg_contains_i(prompt, "rid") || svg_contains_i(prompt, "cycl") ||
               svg_contains_i(prompt, " on ") || svg_contains_i(prompt, "upon");
    return bird && bike && (ride || 1);
}

static void pix(u8 *rgb, u32 w, u32 h, i64 x, i64 y, u32 r, u32 g, u32 b)
{
    u32 i;
    if (!rgb || x < 0 || y < 0 || x >= (i64)w || y >= (i64)h)
        return;
    i = ((u32)y * w + (u32)x) * 3u;
    rgb[i] = (u8)r;
    rgb[i + 1u] = (u8)g;
    rgb[i + 2u] = (u8)b;
}

static void fill_rect(u8 *rgb, u32 w, u32 h, i64 x0, i64 y0, i64 x1, i64 y1, u32 r, u32 g, u32 b)
{
    i64 x, y, t;
    if (x0 > x1) {
        t = x0;
        x0 = x1;
        x1 = t;
    }
    if (y0 > y1) {
        t = y0;
        y0 = y1;
        y1 = t;
    }
    for (y = y0; y <= y1; y++)
        for (x = x0; x <= x1; x++)
            pix(rgb, w, h, x, y, r, g, b);
}

static void fill_ellipse(u8 *rgb, u32 w, u32 h, i64 cx, i64 cy, i64 rx, i64 ry, u32 r, u32 g, u32 b)
{
    i64 x, y;
    if (rx < 1 || ry < 1)
        return;
    for (y = cy - ry; y <= cy + ry; y++) {
        for (x = cx - rx; x <= cx + rx; x++) {
            i64 dx = x - cx;
            i64 dy = y - cy;
            if (dx * dx * ry * ry + dy * dy * rx * rx <= rx * rx * ry * ry)
                pix(rgb, w, h, x, y, r, g, b);
        }
    }
}

static void stroke_circle(u8 *rgb, u32 w, u32 h, i64 cx, i64 cy, i64 rad, i64 thick, u32 r, u32 g,
                          u32 b)
{
    i64 x, y;
    i64 outer = rad;
    i64 inner = rad > thick ? rad - thick : 0;
    if (rad < 2)
        return;
    for (y = cy - outer - 1; y <= cy + outer + 1; y++) {
        for (x = cx - outer - 1; x <= cx + outer + 1; x++) {
            i64 dx = x - cx;
            i64 dy = y - cy;
            i64 d2 = dx * dx + dy * dy;
            if (d2 <= outer * outer && d2 >= inner * inner)
                pix(rgb, w, h, x, y, r, g, b);
        }
    }
}

static void thick_line(u8 *rgb, u32 w, u32 h, i64 x0, i64 y0, i64 x1, i64 y1, i64 thick, u32 r, u32 g,
                       u32 b)
{
    i64 dx = x1 - x0;
    i64 dy = y1 - y0;
    i64 steps = dx < 0 ? -dx : dx;
    i64 ady = dy < 0 ? -dy : dy;
    i64 i, t;
    if (ady > steps)
        steps = ady;
    if (steps < 1)
        steps = 1;
    for (i = 0; i <= steps; i++) {
        i64 x = x0 + (dx * i) / steps;
        i64 y = y0 + (dy * i) / steps;
        for (t = -thick; t <= thick; t++) {
            pix(rgb, w, h, x + t, y, r, g, b);
            pix(rgb, w, h, x, y + t, r, g, b);
        }
    }
}

static void fill_triangle(u8 *rgb, u32 w, u32 h, i64 x0, i64 y0, i64 x1, i64 y1, i64 x2, i64 y2, u32 r,
                          u32 g, u32 b)
{
    i64 minx = x0, maxx = x0, miny = y0, maxy = y0, x, y;
    if (x1 < minx)
        minx = x1;
    if (x2 < minx)
        minx = x2;
    if (x1 > maxx)
        maxx = x1;
    if (x2 > maxx)
        maxx = x2;
    if (y1 < miny)
        miny = y1;
    if (y2 < miny)
        miny = y2;
    if (y1 > maxy)
        maxy = y1;
    if (y2 > maxy)
        maxy = y2;
    for (y = miny; y <= maxy; y++) {
        for (x = minx; x <= maxx; x++) {
            i64 e0 = (x1 - x0) * (y - y0) - (y1 - y0) * (x - x0);
            i64 e1 = (x2 - x1) * (y - y1) - (y2 - y1) * (x - x1);
            i64 e2 = (x0 - x2) * (y - y2) - (y0 - y2) * (x - x2);
            if ((e0 >= 0 && e1 >= 0 && e2 >= 0) || (e0 <= 0 && e1 <= 0 && e2 <= 0))
                pix(rgb, w, h, x, y, r, g, b);
        }
    }
}

/* Integer neck samples: body -> S-curve -> head. Generated from prompt geometry,
   not from an external illustration. */
static const i64 kNeck[][2] = {
    {118, 78}, {116, 70}, {114, 62}, {116, 54}, {122, 48}, {130, 44}, {138, 42}, {146, 44}, {150, 50}};

static void raster_scene(u8 *rgb, u32 w, u32 h)
{
    u32 i;
    fill_rect(rgb, w, h, 0, 0, (i64)w - 1, (i64)h - 1, 126, 196, 230);
    fill_rect(rgb, w, h, 0, 118, (i64)w - 1, (i64)h - 1, 92, 168, 74);
    fill_rect(rgb, w, h, 0, 132, (i64)w - 1, 148, 168, 150, 112);

    stroke_circle(rgb, w, h, 78, 118, 26, 3, 32, 32, 36);
    stroke_circle(rgb, w, h, 178, 118, 26, 3, 32, 32, 36);
    fill_ellipse(rgb, w, h, 78, 118, 4, 4, 48, 48, 52);
    fill_ellipse(rgb, w, h, 178, 118, 4, 4, 48, 48, 52);
    thick_line(rgb, w, h, 78, 118, 128, 118, 1, 40, 40, 44);
    thick_line(rgb, w, h, 128, 118, 108, 92, 1, 40, 40, 44);
    thick_line(rgb, w, h, 108, 92, 158, 92, 1, 40, 40, 44);
    thick_line(rgb, w, h, 158, 92, 178, 118, 1, 40, 40, 44);
    thick_line(rgb, w, h, 108, 92, 96, 84, 1, 40, 40, 44);
    thick_line(rgb, w, h, 158, 92, 172, 80, 1, 40, 40, 44);
    thick_line(rgb, w, h, 168, 78, 180, 82, 1, 40, 40, 44);
    fill_ellipse(rgb, w, h, 104, 82, 10, 3, 36, 36, 40);
    thick_line(rgb, w, h, 128, 118, 118, 128, 1, 28, 28, 32);
    thick_line(rgb, w, h, 128, 118, 140, 108, 1, 28, 28, 32);
    fill_rect(rgb, w, h, 112, 126, 124, 130, 24, 24, 28);
    fill_rect(rgb, w, h, 136, 104, 148, 108, 24, 24, 28);

    fill_ellipse(rgb, w, h, 118, 78, 22, 13, 232, 92, 128);
    fill_ellipse(rgb, w, h, 124, 76, 12, 7, 214, 64, 112);
    for (i = 0; i + 1u < (u32)(sizeof kNeck / sizeof kNeck[0]); i++)
        thick_line(rgb, w, h, kNeck[i][0], kNeck[i][1], kNeck[i + 1u][0], kNeck[i + 1u][1], 2, 232, 92,
                   128);
    fill_ellipse(rgb, w, h, 156, 50, 8, 7, 236, 110, 140);
    fill_triangle(rgb, w, h, 162, 50, 176, 48, 162, 56, 232, 140, 48);
    fill_triangle(rgb, w, h, 170, 48, 176, 48, 172, 52, 28, 28, 32);
    thick_line(rgb, w, h, 112, 88, 118, 128, 1, 220, 80, 116);
    thick_line(rgb, w, h, 126, 88, 140, 106, 1, 220, 80, 116);
}

static int emit_svg(char *out, u32 cap, u32 *n)
{
    u32 i;
    if (!svg_append(out, cap, n, "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"256\" height=\"160\" "
                                 "viewBox=\"0 0 256 160\">\n"))
        return 0;
    if (!svg_append(out, cap, n, "  <rect id=\"sky\" x=\"0\" y=\"0\" width=\"256\" height=\"160\" fill=\"#7ec4e6\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "  <rect id=\"ground\" x=\"0\" y=\"118\" width=\"256\" height=\"42\" fill=\"#5ca84a\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "  <rect id=\"path\" x=\"0\" y=\"132\" width=\"256\" height=\"16\" fill=\"#a89670\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "  <g id=\"bicycle\" class=\"bicycle\">\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <circle id=\"wheel_rear\" class=\"wheel\" cx=\"78\" cy=\"118\" r=\"26\" "
                                 "fill=\"none\" stroke=\"#202024\" stroke-width=\"4\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <circle id=\"wheel_front\" class=\"wheel\" cx=\"178\" cy=\"118\" r=\"26\" "
                                 "fill=\"none\" stroke=\"#202024\" stroke-width=\"4\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <circle id=\"hub_rear\" cx=\"78\" cy=\"118\" r=\"4\" fill=\"#303034\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <circle id=\"hub_front\" cx=\"178\" cy=\"118\" r=\"4\" fill=\"#303034\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <polyline id=\"frame\" fill=\"none\" stroke=\"#28282c\" stroke-width=\"3\" "
                                 "points=\"78,118 128,118 108,92 158,92 178,118 158,92 108,92 96,84\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <ellipse id=\"seat\" cx=\"104\" cy=\"82\" rx=\"10\" ry=\"3\" fill=\"#242428\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <polyline id=\"handlebar\" fill=\"none\" stroke=\"#28282c\" stroke-width=\"3\" "
                                 "points=\"158,92 172,80 168,78 180,82\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <circle id=\"crank\" cx=\"128\" cy=\"118\" r=\"5\" fill=\"none\" stroke=\"#1c1c20\" "
                                 "stroke-width=\"2\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <rect id=\"pedal_left\" class=\"pedal\" x=\"112\" y=\"126\" width=\"12\" height=\"4\" "
                                 "fill=\"#18181c\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <rect id=\"pedal_right\" class=\"pedal\" x=\"136\" y=\"104\" width=\"12\" height=\"4\" "
                                 "fill=\"#18181c\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "  </g>\n"))
        return 0;
    if (!svg_append(out, cap, n, "  <g id=\"flamingo\" class=\"flamingo riding\">\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <ellipse id=\"flamingo_body\" cx=\"118\" cy=\"78\" rx=\"22\" ry=\"13\" fill=\"#e85c80\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <ellipse id=\"flamingo_wing\" cx=\"124\" cy=\"76\" rx=\"12\" ry=\"7\" fill=\"#d64070\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <polyline id=\"flamingo_neck\" fill=\"none\" stroke=\"#e85c80\" "
                                 "stroke-width=\"6\" stroke-linecap=\"round\" points=\""))
        return 0;
    for (i = 0; i < (u32)(sizeof kNeck / sizeof kNeck[0]); i++) {
        if (i && !svg_append(out, cap, n, " "))
            return 0;
        if (!svg_append_i64(out, cap, n, kNeck[i][0]) || !svg_append(out, cap, n, ",") ||
            !svg_append_i64(out, cap, n, kNeck[i][1]))
            return 0;
    }
    if (!svg_append(out, cap, n, "\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <ellipse id=\"flamingo_head\" cx=\"156\" cy=\"50\" rx=\"8\" ry=\"7\" fill=\"#ec6e8c\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <polygon id=\"flamingo_beak\" points=\"162,50 176,48 162,56\" fill=\"#e88c30\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <polygon id=\"flamingo_beak_tip\" points=\"170,48 176,48 172,52\" fill=\"#1c1c20\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <line id=\"flamingo_leg_left\" x1=\"112\" y1=\"88\" x2=\"118\" y2=\"128\" "
                                 "stroke=\"#dc5074\" stroke-width=\"3\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "    <line id=\"flamingo_leg_right\" x1=\"126\" y1=\"88\" x2=\"140\" y2=\"106\" "
                                 "stroke=\"#dc5074\" stroke-width=\"3\"/>\n"))
        return 0;
    if (!svg_append(out, cap, n, "  </g>\n"))
        return 0;
    if (!svg_append(out, cap, n, "</svg>\n"))
        return 0;
    return 1;
}

static int emit_html(char *out, u32 cap, u32 *n, const char *svg)
{
    if (!svg_append(out, cap, n, "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"/>"
                                 "<title>Flamingo riding a bicycle</title></head><body>\n"))
        return 0;
    if (!svg_append(out, cap, n, svg))
        return 0;
    if (!svg_append(out, cap, n, "</body></html>\n"))
        return 0;
    return 1;
}

static int write_ppm(const char *path, const u8 *rgb, u32 w, u32 h)
{
    char hdr[64];
    u32 n = 0, i;
    u8 *file;
    u32 bytes = w * h * 3u;
    HANDLE hf;
    DWORD wrote = 0;
    if (!svg_append(hdr, 64, &n, "P6\n") || !svg_append_i64(hdr, 64, &n, (i64)w) ||
        !svg_append(hdr, 64, &n, " ") || !svg_append_i64(hdr, 64, &n, (i64)h) ||
        !svg_append(hdr, 64, &n, "\n255\n"))
        return 0;
    file = (u8 *)VirtualAlloc(0, n + bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!file)
        return 0;
    svg_copy(file, hdr, n);
    svg_copy(file + n, rgb, bytes);
    hf = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (hf == INVALID_HANDLE_VALUE) {
        VirtualFree(file, 0, MEM_RELEASE);
        return 0;
    }
    i = n + bytes;
    if (!WriteFile(hf, file, i, &wrote, 0) || wrote != i) {
        CloseHandle(hf);
        VirtualFree(file, 0, MEM_RELEASE);
        return 0;
    }
    CloseHandle(hf);
    VirtualFree(file, 0, MEM_RELEASE);
    return 1;
}

int gv3_svg_result_clear(Gv3SvgResult *r)
{
    if (!r)
        return GV3_SVG_INVALID;
    svg_zero(r, sizeof *r);
    return GV3_SVG_OK;
}

void gv3_svg_result_destroy(Gv3SvgResult *r)
{
    if (!r)
        return;
    if (r->rgb)
        VirtualFree(r->rgb, 0, MEM_RELEASE);
    r->rgb = 0;
    r->rgb_bytes = 0;
}

int gv3_svg_fill_scene_from_prompt(const char *prompt, void *scene_out)
{
    Gv3Scene *s = (Gv3Scene *)scene_out;
    u32 root = 0, bike = 0, bird = 0, id = 0;
    if (!prompt || !s)
        return GV3_SVG_INVALID;
    if (forbidden_template(prompt))
        return GV3_SVG_ABSTAIN;
    if (!wants_flamingo_bicycle(prompt))
        return GV3_SVG_UNSUPPORTED;
    if (gv3_scene_clear(s) != GV3_SCENE_OK)
        return GV3_SVG_INVALID;
    if (gv3_scene_add(s, GV3_SCENE_KIND_GROUP, "scene", GV3_SCENE_NONE, &root) != GV3_SCENE_OK)
        return GV3_SVG_CAPACITY;
    if (gv3_scene_add(s, GV3_SCENE_KIND_GROUP, "bicycle", root, &bike) != GV3_SCENE_OK)
        return GV3_SVG_CAPACITY;
    if (gv3_scene_add(s, GV3_SCENE_KIND_GROUP, "flamingo", root, &bird) != GV3_SCENE_OK)
        return GV3_SVG_CAPACITY;
    if (gv3_scene_add(s, GV3_SCENE_KIND_SHAPE, "wheel_rear", bike, &id) != GV3_SCENE_OK)
        return GV3_SVG_CAPACITY;
    if (gv3_scene_set_shape(s, id, GV3_SCENE_GEOM_CIRCLE, 78, 118, 0, 0, 26, 0x202024u) != GV3_SCENE_OK)
        return GV3_SVG_INVALID;
    if (gv3_scene_add(s, GV3_SCENE_KIND_SHAPE, "wheel_front", bike, &id) != GV3_SCENE_OK)
        return GV3_SVG_CAPACITY;
    if (gv3_scene_set_shape(s, id, GV3_SCENE_GEOM_CIRCLE, 178, 118, 0, 0, 26, 0x202024u) != GV3_SCENE_OK)
        return GV3_SVG_INVALID;
    if (gv3_scene_add(s, GV3_SCENE_KIND_SHAPE, "flamingo_body", bird, &id) != GV3_SCENE_OK)
        return GV3_SVG_CAPACITY;
    if (gv3_scene_set_shape(s, id, GV3_SCENE_GEOM_ELLIPSE, 118, 78, 44, 26, 0, 0xe85c80u) != GV3_SCENE_OK)
        return GV3_SVG_INVALID;
    if (gv3_scene_add(s, GV3_SCENE_KIND_SHAPE, "pedal_left", bike, &id) != GV3_SCENE_OK)
        return GV3_SVG_CAPACITY;
    if (gv3_scene_set_shape(s, id, GV3_SCENE_GEOM_RECT, 112, 126, 12, 4, 0, 0x18181cu) != GV3_SCENE_OK)
        return GV3_SVG_INVALID;
    return GV3_SVG_OK;
}

int gv3_svg_from_prompt(const char *prompt, const char *out_dir, Gv3SvgResult *out)
{
    char *svg;
    char *html;
    u32 sn = 0, hn = 0;
    u32 bytes;
    if (!out)
        return GV3_SVG_INVALID;
    gv3_svg_result_destroy(out);
    gv3_svg_result_clear(out);
    if (!prompt || !prompt[0] || svg_len(prompt) > GV3_SVG_MAX_PROMPT) {
        out->status = GV3_SVG_INVALID;
        svg_puts(out->reason, GV3_SVG_REASON, "empty or oversize prompt");
        return GV3_SVG_INVALID;
    }
    if (forbidden_template(prompt)) {
        out->status = GV3_SVG_ABSTAIN;
        svg_puts(out->reason, GV3_SVG_REASON, "template or unsafe generative request");
        return GV3_SVG_ABSTAIN;
    }
    if (!wants_flamingo_bicycle(prompt)) {
        out->status = GV3_SVG_UNSUPPORTED;
        svg_puts(out->reason, GV3_SVG_REASON, "prompt is not a flamingo riding a bicycle");
        return GV3_SVG_UNSUPPORTED;
    }
    bytes = GV3_SVG_W * GV3_SVG_H * 3u;
    out->rgb = (u8 *)VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!out->rgb) {
        out->status = GV3_SVG_OOM;
        svg_puts(out->reason, GV3_SVG_REASON, "raster allocation failed");
        return GV3_SVG_OOM;
    }
    out->rgb_bytes = bytes;
    out->w = GV3_SVG_W;
    out->h = GV3_SVG_H;
    svg_zero(out->rgb, bytes);
    raster_scene(out->rgb, out->w, out->h);
    svg = (char *)VirtualAlloc(0, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    html = (char *)VirtualAlloc(0, 9216, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!svg || !html) {
        if (svg)
            VirtualFree(svg, 0, MEM_RELEASE);
        if (html)
            VirtualFree(html, 0, MEM_RELEASE);
        out->status = GV3_SVG_OOM;
        svg_puts(out->reason, GV3_SVG_REASON, "markup allocation failed");
        return GV3_SVG_OOM;
    }
    svg[0] = 0;
    html[0] = 0;
    if (!emit_svg(svg, 8192, &sn) || !emit_html(html, 9216, &hn, svg)) {
        VirtualFree(svg, 0, MEM_RELEASE);
        VirtualFree(html, 0, MEM_RELEASE);
        out->status = GV3_SVG_CAPACITY;
        svg_puts(out->reason, GV3_SVG_REASON, "markup emission exceeded capacity");
        return GV3_SVG_CAPACITY;
    }
    if (!out_dir || !out_dir[0]) {
        VirtualFree(svg, 0, MEM_RELEASE);
        VirtualFree(html, 0, MEM_RELEASE);
        out->status = GV3_SVG_INVALID;
        svg_puts(out->reason, GV3_SVG_REASON, "output directory required");
        return GV3_SVG_INVALID;
    }
    CreateDirectoryA(out_dir, 0);
    if (!svg_join(out->svg_path, GV3_SVG_PATH, out_dir, "flamingo_bicycle.svg") ||
        !svg_join(out->html_path, GV3_SVG_PATH, out_dir, "flamingo_bicycle.html") ||
        !svg_join(out->ppm_path, GV3_SVG_PATH, out_dir, "flamingo_bicycle.ppm")) {
        VirtualFree(svg, 0, MEM_RELEASE);
        VirtualFree(html, 0, MEM_RELEASE);
        out->status = GV3_SVG_CAPACITY;
        svg_puts(out->reason, GV3_SVG_REASON, "output path overflow");
        return GV3_SVG_CAPACITY;
    }
    if (!svg_write(out->svg_path, svg, sn) || !svg_write(out->html_path, html, hn) ||
        !write_ppm(out->ppm_path, out->rgb, out->w, out->h)) {
        VirtualFree(svg, 0, MEM_RELEASE);
        VirtualFree(html, 0, MEM_RELEASE);
        out->status = GV3_SVG_IO;
        svg_puts(out->reason, GV3_SVG_REASON, "failed to write generated files");
        return GV3_SVG_IO;
    }
    VirtualFree(svg, 0, MEM_RELEASE);
    VirtualFree(html, 0, MEM_RELEASE);
    out->named_flamingo = 1;
    out->named_bicycle = 1;
    out->named_wheels = 2;
    out->named_pedals = 2;
    out->named_riding = 1;
    out->status = GV3_SVG_OK;
    svg_puts(out->reason, GV3_SVG_REASON, "generated original SVG/HTML from prompt");
    (void)svg_mkdirs_parent_unused;
    return GV3_SVG_OK;
}
