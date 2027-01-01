/* Visual measurement and bounded graphics intelligence. Kernel32 only, no CRT. */
#include "gv3_sem.h"
#include "gv3_media_sem.h"
#include "gv3_vision_ir.h"

#define VIS_MAX 32
#define VIS_AT(p, r, c) ((p)[(r) * VIS_MAX + (c)])

#define GFX_TOK_MAX 96
#define GFX_TOK_LEN 40
#define GFX_TEXT 2048

static u32 vis_luma(u32 r, u32 g, u32 b) { return (r * 77u + g * 150u + b * 29u) >> 8; }

int gv3_vision_count(const char *grid, i64 *objects) {
    int *cell, *seen, *sr, *sc;
    int rows = 0, cols = 0, c = 0, r, k, nobj = 0;
    const char *p;
    if (!grid || !objects) return SEM_INVALID;
    cell = (int *)gv_alloc((u64)VIS_MAX * VIS_MAX * sizeof(int));
    seen = (int *)gv_alloc((u64)VIS_MAX * VIS_MAX * sizeof(int));
    sr = (int *)gv_alloc((u64)VIS_MAX * VIS_MAX * sizeof(int));
    sc = (int *)gv_alloc((u64)VIS_MAX * VIS_MAX * sizeof(int));
    if (!cell || !seen || !sr || !sc) { gv_free(cell); gv_free(seen); gv_free(sr); gv_free(sc); return SEM_CAPACITY; }
    gv_zero(cell, (u64)VIS_MAX * VIS_MAX * sizeof(int));
    gv_zero(seen, (u64)VIS_MAX * VIS_MAX * sizeof(int));
    p = grid;
    while (*p && rows < VIS_MAX) {
        if (*p >= '0' && *p <= '9') {
            if (c < VIS_MAX) VIS_AT(cell, rows, c) = *p - '0';
            c++;
            if (c > cols) cols = c;
        } else if (*p == '/' || *p == ';' || *p == '\n') {
            if (c) { rows++; c = 0; }
        }
        p++;
    }
    if (c) rows++;
    for (r = 0; r < rows; r++) for (k = 0; k < cols; k++) {
        int sp = 0, color;
        if (VIS_AT(seen, r, k) || !VIS_AT(cell, r, k)) continue;
        color = VIS_AT(cell, r, k); nobj++;
        sr[sp] = r; sc[sp] = k; VIS_AT(seen, r, k) = 1; sp++;
        while (sp) {
            int cr = sr[--sp], cc = sc[sp], d;
            static const int dr[4] = { -1, 1, 0, 0 };
            static const int dc[4] = { 0, 0, -1, 1 };
            for (d = 0; d < 4; d++) {
                int nr = cr + dr[d], nc = cc + dc[d];
                if (nr < 0 || nc < 0 || nr >= rows || nc >= cols) continue;
                if (VIS_AT(seen, nr, nc) || VIS_AT(cell, nr, nc) != color) continue;
                VIS_AT(seen, nr, nc) = 1; sr[sp] = nr; sc[sp] = nc; sp++;
            }
        }
    }
    *objects = nobj;
    gv_free(cell); gv_free(seen); gv_free(sr); gv_free(sc);
    return SEM_OK;
}

int gv3_vision_objects_rgb(const u8 *rgb, u32 w, u32 h, u32 *objects) {
    u8 *seen;
    u32 *stack;
    u32 i, pix, nobj = 0, bg_inv = 0, scap;
    u64 sum = 0;
    if (!rgb || !objects || !w || !h || w > 16384u || h > 16384u) return 0;
    pix = w * h;
    if ((u64)w * h > 0x1000000ull) return 0;
    seen = (u8 *)gv_alloc(pix);
    scap = pix;
    stack = (u32 *)gv_alloc((u64)scap * 4u);
    if (!seen || !stack) { gv_free(seen); gv_free(stack); return 0; }
    gv_zero(seen, pix);
    for (i = 0; i < pix; i++) sum += vis_luma(rgb[i * 3], rgb[i * 3 + 1], rgb[i * 3 + 2]);
    if (sum / pix < 80u) bg_inv = 1;
    for (i = 0; i < pix && nobj < 4096u; i++) {
        u32 sp = 0, n = 0, p, x, y;
        u32 y0;
        if (seen[i]) continue;
        y0 = vis_luma(rgb[i * 3], rgb[i * 3 + 1], rgb[i * 3 + 2]);
        if ((!bg_inv && y0 >= 230u) || (bg_inv && y0 <= 25u)) { seen[i] = 1; continue; }
        stack[sp++] = i; seen[i] = 1;
        while (sp) {
            int d;
            static const int dx[4] = { 1, -1, 0, 0 };
            static const int dy[4] = { 0, 0, 1, -1 };
            p = stack[--sp]; n++;
            x = p % w; y = p / w;
            for (d = 0; d < 4; d++) {
                int nx = (int)x + dx[d], ny = (int)y + dy[d];
                u32 k, ly;
                if (nx < 0 || ny < 0 || nx >= (int)w || ny >= (int)h) continue;
                k = (u32)ny * w + (u32)nx;
                if (seen[k]) continue;
                ly = vis_luma(rgb[k * 3], rgb[k * 3 + 1], rgb[k * 3 + 2]);
                if ((!bg_inv && ly >= 230u) || (bg_inv && ly <= 25u)) { seen[k] = 1; continue; }
                seen[k] = 1;
                if (sp < scap) stack[sp++] = k;
            }
        }
        if (n) nobj++;
    }
    *objects = nobj;
    gv_free(seen); gv_free(stack);
    return 1;
}

int gv3_vision_features_rgb(const u8 *rgb, u32 w, u32 h, u32 *objects, u32 *edges, u32 *unique) {
    Gv3MediaSem sem;
    u32 nobj = 0;
    if (!gv3_vision_objects_rgb(rgb, w, h, &nobj)) return 0;
    gv_zero(&sem, sizeof sem);
    if (!gv3_image_stats(rgb, w, h, &sem)) return 0;
    if (objects) *objects = nobj;
    if (edges) *edges = sem.edges;
    if (unique) *unique = sem.unique;
    return 1;
}

int gv3_vision_interpret(const u8 *in, u32 n, void *sem_out, u32 sem_bytes) {
    Gv3MediaSem sem;
    if (!sem_out || sem_bytes < sizeof(Gv3MediaSem)) return 0;
    if (!gv3_media_interpret(in, n, &sem) || !sem.measured) return 0;
    if (sem.kind == GV3_MK_WAV || sem.kind == GV3_MK_PCM) return 0;
    gv_copy(sem_out, &sem, sizeof sem);
    return 1;
}

static char gfx_low(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

static u32 gfx_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int gfx_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (gfx_low(*a) != gfx_low(*b)) return 0;
        a++; b++;
    }
    return *a == *b;
}

static int gfx_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == *b;
}

static void gfx_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int gfx_contains_i(const char *s, const char *needle) {
    u32 i, j, n, m;
    if (!s || !needle) return 0;
    n = gfx_len(s); m = gfx_len(needle);
    if (!m || n < m) return 0;
    for (i = 0; i + m <= n; i++) {
        for (j = 0; j < m; j++) if (gfx_low(s[i + j]) != gfx_low(needle[j])) break;
        if (j == m) return 1;
    }
    return 0;
}

static int gfx_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == ';' || c == '=';
}

static int gfx_hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int gfx_parse_u32(const char *s, u32 *out) {
    u32 v = 0, any = 0;
    if (!s || !out) return 0;
    while (*s >= '0' && *s <= '9') {
        u32 d = (u32)(*s - '0');
        if (v > 429496729u || (v == 429496729u && d > 5u)) return 0;
        v = v * 10u + d; any = 1; s++;
    }
    if (!any || *s) return 0;
    *out = v;
    return 1;
}

static int gfx_parse_i64(const char *s, i64 *out) {
    u64 v = 0, lim;
    int neg = 0, any = 0;
    if (!s || !out) return 0;
    if (*s == '-') { neg = 1; s++; }
    else if (*s == '+') s++;
    lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
    while (*s >= '0' && *s <= '9') {
        u64 d = (u64)(*s - '0');
        if (v > lim / 10ull || (v == lim / 10ull && d > lim % 10ull)) return 0;
        v = v * 10ull + d; any = 1; s++;
    }
    if (!any || *s) return 0;
    if (neg) *out = (v == 9223372036854775808ull) ? (-9223372036854775807LL - 1) : -(i64)v;
    else *out = (i64)v;
    return 1;
}

static int gfx_parse_hex_rgb(const char *s, u32 *r, u32 *g, u32 *b) {
    int h[6], i;
    if (!s || s[0] != '#' || !r || !g || !b) return 0;
    for (i = 0; i < 6; i++) {
        h[i] = gfx_hex(s[i + 1]);
        if (h[i] < 0) return 0;
    }
    if (s[7]) return 0;
    *r = (u32)((h[0] << 4) | h[1]);
    *g = (u32)((h[2] << 4) | h[3]);
    *b = (u32)((h[4] << 4) | h[5]);
    return 1;
}

static int gfx_mul_i64(i64 a, i64 b, i64 *out) {
    i64 lo = -9223372036854775807LL - 1, hi = 9223372036854775807LL;
    if (!out) return 0;
    if (a > 0) {
        if (b > 0) { if (a > hi / b) return 0; }
        else if (b < 0) { if (b < lo / a) return 0; }
    } else if (a < 0) {
        if (b > 0) { if (a < lo / b) return 0; }
        else if (b < 0) { if (a < hi / b) return 0; }
    }
    *out = a * b;
    return 1;
}

static int gfx_add_i64(i64 a, i64 b, i64 *out) {
    if (!out) return 0;
    if (b > 0 && a > 9223372036854775807LL - b) return 0;
    if (b < 0 && a < (-9223372036854775807LL - 1) - b) return 0;
    *out = a + b;
    return 1;
}

typedef struct {
    char t[GFX_TOK_MAX][GFX_TOK_LEN];
    u32 n;
} GfxToks;

static int gfx_tokenize(const char *text, GfxToks *tok) {
    u32 n;
    const char *p;
    if (!text || !tok) return 0;
    tok->n = 0;
    n = gfx_len(text);
    if (n >= GFX_TEXT) return 0;
    p = text;
    while (*p) {
        u32 k = 0;
        while (*p && gfx_space(*p)) p++;
        if (!*p) break;
        if (*p == '#') {
            if (gfx_hex(p[1]) >= 0) {
                if (tok->n >= GFX_TOK_MAX) return 0;
                while (*p && !gfx_space(*p) && k + 1 < GFX_TOK_LEN) tok->t[tok->n][k++] = *p++;
                if (*p && !gfx_space(*p)) return 0;
                tok->t[tok->n][k] = 0;
                tok->n++;
                continue;
            }
            while (*p && *p != '\n') p++;
            continue;
        }
        if (p[0] == '/' && p[1] == '/') {
            while (*p && *p != '\n') p++;
            continue;
        }
        if (tok->n >= GFX_TOK_MAX) return 0;
        while (*p && !gfx_space(*p) && *p != '#' && !(p[0] == '/' && p[1] == '/') && k + 1 < GFX_TOK_LEN)
            tok->t[tok->n][k++] = *p++;
        if (*p && !gfx_space(*p) && *p != '#' && !(p[0] == '/' && p[1] == '/')) return 0;
        tok->t[tok->n][k] = 0;
        tok->n++;
    }
    return 1;
}

static int gfx_name_ok(const char *s) {
    u32 i, n;
    if (!s || !s[0]) return 0;
    n = gfx_len(s);
    if (n >= 32) return 0;
    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') || s[0] == '_')) return 0;
    for (i = 1; i < n; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return 0;
    }
    return 1;
}

static int gfx_forbidden_copy(const char *text) {
    static const char *bad[] = {
        "workshop", "marketplace", "monetiz", "counter-strike", "cs:go", "csgo",
        "valve", "copyright", "skin dump", "steal texture", 0
    };
    u32 i;
    for (i = 0; bad[i]; i++) if (gfx_contains_i(text, bad[i])) return 1;
    return 0;
}

static int gfx_generative(const char *text) {
    static const char *bad[] = {
        "generate artwork", "generate art", "paint me", "draw me", "photoreal",
        "high quality image", "high-quality image", "stable diffusion", "midjourney",
        "create a skin", "generate a skin", "generate texture", "paint a landscape",
        "generative art", "make artwork", "render a portrait", 0
    };
    u32 i;
    for (i = 0; bad[i]; i++) if (gfx_contains_i(text, bad[i])) return 1;
    return 0;
}

static int gfx_unknown_shader(const char *text) {
    static const char *bad[] = {
        "#version", "void main", "gl_fragcolor", "sv_target", "hlsl", "glsl",
        "vertexlitgeneric", "lightmappedgeneric", "unlitgeneric", ".vmt",
        "shader \"", "spir-v", "dxil", "wgsl", 0
    };
    u32 i;
    if (!text) return 0;
    if (text[0] == '#' && (text[1] == 'v' || text[1] == 'V')) return 1;
    for (i = 0; bad[i]; i++) if (gfx_contains_i(text, bad[i])) return 1;
    return 0;
}

int gv3_color_luma(u32 r, u32 g, u32 b, u32 *y) {
    if (!y || r > 255u || g > 255u || b > 255u) return GV3_VIS_INVALID;
    *y = vis_luma(r, g, b);
    return GV3_VIS_OK;
}

int gv3_color_rgb_to_hsv(u32 r, u32 g, u32 b, u32 *h, u32 *s, u32 *v) {
    u32 mx, mn, d;
    i64 hue;
    if (!h || !s || !v || r > 255u || g > 255u || b > 255u) return GV3_VIS_INVALID;
    mx = r; if (g > mx) mx = g; if (b > mx) mx = b;
    mn = r; if (g < mn) mn = g; if (b < mn) mn = b;
    d = mx - mn;
    *v = mx;
    *s = mx ? (d * 255u) / mx : 0;
    if (!d) { *h = 0; return GV3_VIS_OK; }
    if (mx == r) hue = (60 * ((i64)g - (i64)b)) / (i64)d;
    else if (mx == g) hue = (60 * ((i64)b - (i64)r)) / (i64)d + 120;
    else hue = (60 * ((i64)r - (i64)g)) / (i64)d + 240;
    while (hue < 0) hue += 360;
    while (hue >= 360) hue -= 360;
    *h = (u32)hue;
    return GV3_VIS_OK;
}

int gv3_color_rgb_to_ycbcr(u32 r, u32 g, u32 b, u32 *y, u32 *cb, u32 *cr) {
    i64 yy, cbb, crr;
    if (!y || !cb || !cr || r > 255u || g > 255u || b > 255u) return GV3_VIS_INVALID;
    yy = ((i64)r * 77 + (i64)g * 150 + (i64)b * 29) / 256;
    cbb = ((i64)r * -43 + (i64)g * -85 + (i64)b * 128) / 256 + 128;
    crr = ((i64)r * 128 + (i64)g * -107 + (i64)b * -21) / 256 + 128;
    if (yy < 0) yy = 0; if (yy > 255) yy = 255;
    if (cbb < 0) cbb = 0; if (cbb > 255) cbb = 255;
    if (crr < 0) crr = 0; if (crr > 255) crr = 255;
    *y = (u32)yy; *cb = (u32)cbb; *cr = (u32)crr;
    return GV3_VIS_OK;
}

int gv3_geom_affine_i64(i64 x, i64 y, i64 a, i64 b, i64 c, i64 d, i64 tx, i64 ty, i64 *ox, i64 *oy) {
    i64 ax, by, cx, dy, x1, y1;
    if (!ox || !oy) return GV3_VIS_INVALID;
    if (!gfx_mul_i64(a, x, &ax) || !gfx_mul_i64(b, y, &by)) return GV3_VIS_INVALID;
    if (!gfx_mul_i64(c, x, &cx) || !gfx_mul_i64(d, y, &dy)) return GV3_VIS_INVALID;
    if (!gfx_add_i64(ax, by, &x1) || !gfx_add_i64(x1, tx, ox)) return GV3_VIS_INVALID;
    if (!gfx_add_i64(cx, dy, &y1) || !gfx_add_i64(y1, ty, oy)) return GV3_VIS_INVALID;
    return GV3_VIS_OK;
}

int gv3_geom_eval_desc(const char *text, i64 *ox, i64 *oy) {
    GfxToks tok;
    i64 x = 0, y = 0, a = 1, b = 0, c = 0, d = 1, tx = 0, ty = 0;
    u32 i;
    int have_point = 0, have_aff = 0;
    if (!text || !ox || !oy) return GV3_VIS_INVALID;
    if (!gfx_tokenize(text, &tok) || !tok.n) return GV3_VIS_INVALID;
    i = 0;
    if (gfx_ieq(tok.t[i], "geom") || gfx_ieq(tok.t[i], "geometry")) i++;
    while (i < tok.n) {
        if (gfx_ieq(tok.t[i], "affine")) {
            if (i + 6 >= tok.n) return GV3_VIS_INVALID;
            if (!gfx_parse_i64(tok.t[i + 1], &a) || !gfx_parse_i64(tok.t[i + 2], &b) ||
                !gfx_parse_i64(tok.t[i + 3], &c) || !gfx_parse_i64(tok.t[i + 4], &d) ||
                !gfx_parse_i64(tok.t[i + 5], &tx) || !gfx_parse_i64(tok.t[i + 6], &ty))
                return GV3_VIS_INVALID;
            have_aff = 1; i += 7;
            continue;
        }
        if (gfx_ieq(tok.t[i], "translate")) {
            if (i + 2 >= tok.n) return GV3_VIS_INVALID;
            if (!gfx_parse_i64(tok.t[i + 1], &tx) || !gfx_parse_i64(tok.t[i + 2], &ty)) return GV3_VIS_INVALID;
            a = 1; b = 0; c = 0; d = 1; have_aff = 1; i += 3;
            continue;
        }
        if (gfx_ieq(tok.t[i], "rotate90")) {
            a = 0; b = -1; c = 1; d = 0; tx = 0; ty = 0; have_aff = 1; i++;
            continue;
        }
        if (gfx_ieq(tok.t[i], "scale")) {
            if (i + 2 >= tok.n) return GV3_VIS_INVALID;
            if (!gfx_parse_i64(tok.t[i + 1], &a) || !gfx_parse_i64(tok.t[i + 2], &d)) return GV3_VIS_INVALID;
            b = 0; c = 0; tx = 0; ty = 0; have_aff = 1; i += 3;
            continue;
        }
        if (gfx_ieq(tok.t[i], "point")) {
            if (i + 2 >= tok.n) return GV3_VIS_INVALID;
            if (!gfx_parse_i64(tok.t[i + 1], &x) || !gfx_parse_i64(tok.t[i + 2], &y)) return GV3_VIS_INVALID;
            have_point = 1; i += 3;
            continue;
        }
        return GV3_VIS_UNSUPPORTED;
    }
    if (!have_aff || !have_point) return GV3_VIS_INVALID;
    return gv3_geom_affine_i64(x, y, a, b, c, d, tx, ty, ox, oy);
}

int gv3_shader_parse(const char *text, Gv3ShaderMat *out) {
    GfxToks tok;
    u32 i, r, g, b, v;
    int have_dialect = 0, have_albedo = 0;
    if (!text || !out) return GV3_VIS_INVALID;
    gv_zero(out, sizeof *out);
    if (gfx_forbidden_copy(text)) return GV3_VIS_ABSTAIN;
    if (gfx_generative(text)) return GV3_VIS_ABSTAIN;
    if (gfx_unknown_shader(text)) return GV3_VIS_UNSUPPORTED;
    if (!gfx_tokenize(text, &tok) || !tok.n) return GV3_VIS_INVALID;
    i = 0;
    if (!gfx_ieq(tok.t[i], "gv3.mat") && !gfx_ieq(tok.t[i], "material") && !gfx_ieq(tok.t[i], "shader"))
        return GV3_VIS_UNSUPPORTED;
    if (gfx_ieq(tok.t[0], "gv3.mat") || gfx_ieq(tok.t[0], "material") || gfx_ieq(tok.t[0], "shader")) i = 1;
    out->opacity = 255;
    gfx_copy(out->name, sizeof out->name, "unnamed");
    while (i < tok.n) {
        if (gfx_ieq(tok.t[i], "gv3.mat") || gfx_ieq(tok.t[i], "material")) { i++; continue; }
        if (gfx_ieq(tok.t[i], "name") || gfx_ieq(tok.t[i], "id")) {
            if (i + 1 >= tok.n || !gfx_name_ok(tok.t[i + 1])) return GV3_VIS_INVALID;
            gfx_copy(out->name, sizeof out->name, tok.t[i + 1]);
            i += 2; continue;
        }
        if (gfx_ieq(tok.t[i], "dialect") || gfx_ieq(tok.t[i], "model")) {
            if (i + 1 >= tok.n) return GV3_VIS_INVALID;
            if (gfx_ieq(tok.t[i + 1], "unlit")) out->dialect = GV3_SHD_UNLIT;
            else if (gfx_ieq(tok.t[i + 1], "lambert")) out->dialect = GV3_SHD_LAMBERT;
            else return GV3_VIS_UNSUPPORTED;
            have_dialect = 1; i += 2; continue;
        }
        if (gfx_ieq(tok.t[i], "unlit")) { out->dialect = GV3_SHD_UNLIT; have_dialect = 1; i++; continue; }
        if (gfx_ieq(tok.t[i], "lambert")) { out->dialect = GV3_SHD_LAMBERT; have_dialect = 1; i++; continue; }
        if (gfx_ieq(tok.t[i], "albedo") || gfx_ieq(tok.t[i], "color")) {
            if (i + 1 >= tok.n) return GV3_VIS_INVALID;
            if (tok.t[i + 1][0] == '#') {
                if (!gfx_parse_hex_rgb(tok.t[i + 1], &r, &g, &b)) return GV3_VIS_INVALID;
                out->albedo_r = r; out->albedo_g = g; out->albedo_b = b;
                have_albedo = 1; i += 2; continue;
            }
            if (i + 3 >= tok.n) return GV3_VIS_INVALID;
            if (!gfx_parse_u32(tok.t[i + 1], &r) || !gfx_parse_u32(tok.t[i + 2], &g) || !gfx_parse_u32(tok.t[i + 3], &b))
                return GV3_VIS_INVALID;
            if (r > 255u || g > 255u || b > 255u) return GV3_VIS_INVALID;
            out->albedo_r = r; out->albedo_g = g; out->albedo_b = b;
            have_albedo = 1; i += 4; continue;
        }
        if (gfx_ieq(tok.t[i], "opacity") || gfx_ieq(tok.t[i], "alpha")) {
            if (i + 1 >= tok.n || !gfx_parse_u32(tok.t[i + 1], &v) || v > 255u) return GV3_VIS_INVALID;
            out->opacity = v; i += 2; continue;
        }
        if (gfx_ieq(tok.t[i], "roughness")) {
            if (i + 1 >= tok.n || !gfx_parse_u32(tok.t[i + 1], &v) || v > 255u) return GV3_VIS_INVALID;
            out->roughness = v; i += 2; continue;
        }
        if (gfx_ieq(tok.t[i], "intensity")) {
            if (i + 1 >= tok.n || !gfx_parse_u32(tok.t[i + 1], &v) || v > 255u) return GV3_VIS_INVALID;
            i += 2; continue;
        }
        if (gfx_name_ok(tok.t[i]) && gfx_eq(out->name, "unnamed")) {
            gfx_copy(out->name, sizeof out->name, tok.t[i]);
            i++; continue;
        }
        return GV3_VIS_UNSUPPORTED;
    }
    if (!have_dialect || !have_albedo) return GV3_VIS_INVALID;
    out->parsed = 1;
    return GV3_VIS_OK;
}

int gv3_shader_eval(const Gv3ShaderMat *mat, u32 intensity, u32 *r, u32 *g, u32 *b) {
    u32 k;
    if (!mat || !r || !g || !b || !mat->parsed) return GV3_VIS_INVALID;
    if (intensity > 255u) return GV3_VIS_INVALID;
    if (mat->dialect == GV3_SHD_UNLIT) k = 255u;
    else if (mat->dialect == GV3_SHD_LAMBERT) k = intensity;
    else return GV3_VIS_UNSUPPORTED;
    *r = (mat->albedo_r * k) / 255u;
    *g = (mat->albedo_g * k) / 255u;
    *b = (mat->albedo_b * k) / 255u;
    return GV3_VIS_OK;
}

static int gfx_put_u32(char *out, u32 cap, u32 *n, u32 v) {
    char t[12];
    u32 i = 12, k;
    if (!out || !n) return 0;
    do { t[--i] = (char)('0' + (v % 10u)); v /= 10u; } while (v);
    for (k = i; k < 12; k++) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = t[k];
    }
    return 1;
}

static int gfx_put_i64_full(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    u32 i = 24, k;
    u64 u;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        u = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else u = (u64)v;
    do { t[--i] = (char)('0' + (u % 10ull)); u /= 10ull; } while (u);
    if (neg) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = '-';
    }
    for (k = i; k < 24; k++) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = t[k];
    }
    return 1;
}

static int gfx_puts(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    return 1;
}

int gv3_vision_graphics_ask(const char *text, char *answer, u32 cap) {
    GfxToks tok;
    Gv3ShaderMat mat;
    u32 n = 0, y, h, s, v, cb, cr, r, g, b, intensity = 255;
    i64 ox, oy;
    int rc;
    if (!text || !answer || cap < 8) return GV3_VIS_INVALID;
    answer[0] = 0;
    if (gfx_forbidden_copy(text) || gfx_generative(text)) {
        gfx_puts(answer, cap, &n, "abstain=unsupported_generative_artwork");
        answer[n] = 0;
        return GV3_VIS_ABSTAIN;
    }
    if (gfx_unknown_shader(text)) {
        gfx_puts(answer, cap, &n, "fail_closed=unknown_shader_dialect");
        answer[n] = 0;
        return GV3_VIS_UNSUPPORTED;
    }
    if (!gfx_tokenize(text, &tok) || !tok.n) return GV3_VIS_INVALID;

    if (gfx_ieq(tok.t[0], "color") || gfx_ieq(tok.t[0], "luma") || gfx_ieq(tok.t[0], "hsv") || gfx_ieq(tok.t[0], "ycbcr")) {
        u32 i = 0, rr, gg, bb;
        const char *mode = tok.t[0];
        if (gfx_ieq(tok.t[0], "color")) {
            if (tok.n < 2) return GV3_VIS_INVALID;
            mode = tok.t[1]; i = 2;
        } else i = 1;
        if (i + 2 >= tok.n && !(i < tok.n && tok.t[i][0] == '#')) return GV3_VIS_INVALID;
        if (i < tok.n && tok.t[i][0] == '#') {
            if (!gfx_parse_hex_rgb(tok.t[i], &rr, &gg, &bb) || i + 1 != tok.n) return GV3_VIS_INVALID;
        } else {
            if (i + 2 >= tok.n) return GV3_VIS_INVALID;
            if (!gfx_parse_u32(tok.t[i], &rr) || !gfx_parse_u32(tok.t[i + 1], &gg) || !gfx_parse_u32(tok.t[i + 2], &bb))
                return GV3_VIS_INVALID;
            if (i + 3 != tok.n) return GV3_VIS_INVALID;
        }
        if (gfx_ieq(mode, "luma")) {
            rc = gv3_color_luma(rr, gg, bb, &y);
            if (rc != GV3_VIS_OK) return rc;
            if (!gfx_puts(answer, cap, &n, "luma=") || !gfx_put_u32(answer, cap, &n, y)) return GV3_VIS_CAPACITY;
            answer[n] = 0;
            return GV3_VIS_OK;
        }
        if (gfx_ieq(mode, "hsv")) {
            rc = gv3_color_rgb_to_hsv(rr, gg, bb, &h, &s, &v);
            if (rc != GV3_VIS_OK) return rc;
            if (!gfx_puts(answer, cap, &n, "hsv=") || !gfx_put_u32(answer, cap, &n, h) ||
                !gfx_puts(answer, cap, &n, ",") || !gfx_put_u32(answer, cap, &n, s) ||
                !gfx_puts(answer, cap, &n, ",") || !gfx_put_u32(answer, cap, &n, v))
                return GV3_VIS_CAPACITY;
            answer[n] = 0;
            return GV3_VIS_OK;
        }
        if (gfx_ieq(mode, "ycbcr")) {
            rc = gv3_color_rgb_to_ycbcr(rr, gg, bb, &y, &cb, &cr);
            if (rc != GV3_VIS_OK) return rc;
            if (!gfx_puts(answer, cap, &n, "ycbcr=") || !gfx_put_u32(answer, cap, &n, y) ||
                !gfx_puts(answer, cap, &n, ",") || !gfx_put_u32(answer, cap, &n, cb) ||
                !gfx_puts(answer, cap, &n, ",") || !gfx_put_u32(answer, cap, &n, cr))
                return GV3_VIS_CAPACITY;
            answer[n] = 0;
            return GV3_VIS_OK;
        }
        return GV3_VIS_UNSUPPORTED;
    }

    if (gfx_ieq(tok.t[0], "geom") || gfx_ieq(tok.t[0], "geometry") || gfx_ieq(tok.t[0], "affine") ||
        gfx_ieq(tok.t[0], "rotate90") || gfx_ieq(tok.t[0], "translate") || gfx_ieq(tok.t[0], "scale")) {
        rc = gv3_geom_eval_desc(text, &ox, &oy);
        if (rc != GV3_VIS_OK) return rc;
        if (!gfx_puts(answer, cap, &n, "point=") || !gfx_put_i64_full(answer, cap, &n, ox) ||
            !gfx_puts(answer, cap, &n, ",") || !gfx_put_i64_full(answer, cap, &n, oy))
            return GV3_VIS_CAPACITY;
        answer[n] = 0;
        return GV3_VIS_OK;
    }

    if (gfx_ieq(tok.t[0], "gv3.mat") || gfx_ieq(tok.t[0], "material") || gfx_ieq(tok.t[0], "shader")) {
        u32 i;
        rc = gv3_shader_parse(text, &mat);
        for (i = 0; i < tok.n; i++) {
            if (gfx_ieq(tok.t[i], "intensity")) {
                if (i + 1 >= tok.n || !gfx_parse_u32(tok.t[i + 1], &intensity) || intensity > 255u)
                    return GV3_VIS_INVALID;
            }
        }
        if (rc != GV3_VIS_OK) {
            if (rc == GV3_VIS_UNSUPPORTED) {
                gfx_puts(answer, cap, &n, "fail_closed=unknown_shader_dialect");
                answer[n] = 0;
            }
            return rc;
        }
        rc = gv3_shader_eval(&mat, intensity, &r, &g, &b);
        if (rc != GV3_VIS_OK) return rc;
        if (!gfx_puts(answer, cap, &n, "shader=") ||
            !gfx_puts(answer, cap, &n, mat.dialect == GV3_SHD_UNLIT ? "unlit" : "lambert") ||
            !gfx_puts(answer, cap, &n, " albedo=") ||
            !gfx_put_u32(answer, cap, &n, mat.albedo_r) || !gfx_puts(answer, cap, &n, ",") ||
            !gfx_put_u32(answer, cap, &n, mat.albedo_g) || !gfx_puts(answer, cap, &n, ",") ||
            !gfx_put_u32(answer, cap, &n, mat.albedo_b) ||
            !gfx_puts(answer, cap, &n, " color=") ||
            !gfx_put_u32(answer, cap, &n, r) || !gfx_puts(answer, cap, &n, ",") ||
            !gfx_put_u32(answer, cap, &n, g) || !gfx_puts(answer, cap, &n, ",") ||
            !gfx_put_u32(answer, cap, &n, b))
            return GV3_VIS_CAPACITY;
        answer[n] = 0;
        return GV3_VIS_OK;
    }

    return GV3_VIS_UNKNOWN;
}
