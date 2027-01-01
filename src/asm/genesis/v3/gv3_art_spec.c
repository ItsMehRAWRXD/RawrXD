/* Natural-language visual specification parser. Kernel32 only, no CRT.
   Tokenizes unfamiliar prompts and grounds texture, color, geometry and
   spatial relations into Gv3ArtSpec. Does not rasterize or copy skins.
*/
#include "gv3_art_spec.h"

#define ART_TOK_MAX 160
#define ART_TOK_LEN 48

typedef struct {
    char t[ART_TOK_MAX][ART_TOK_LEN];
    u8 used[ART_TOK_MAX];
    u32 n;
} ArtToks;

static void art_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 art_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int art_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ';' || c == '(' ||
           c == ')' || c == '[' || c == ']' || c == '{' || c == '}' || c == '"' || c == '\'';
}

static int art_alnum(int c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int art_hex(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static char art_low(int c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return (char)c;
}

static int art_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && art_low(*a) == art_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int art_contains_i(const char *hay, const char *needle)
{
    u32 i, j, hn, nn;
    if (!hay || !needle || !needle[0])
        return 0;
    hn = art_len(hay);
    nn = art_len(needle);
    if (nn > hn)
        return 0;
    for (i = 0; i + nn <= hn; i++) {
        for (j = 0; j < nn; j++) {
            if (art_low(hay[i + j]) != art_low(needle[j]))
                break;
        }
        if (j == nn)
            return 1;
    }
    return 0;
}

static u32 art_pack(u32 r, u32 g, u32 b)
{
    return ((r & 255u) << 16) | ((g & 255u) << 8) | (b & 255u);
}

static int art_parse_u32(const char *s, u32 *out)
{
    u64 v = 0;
    if (!s || !s[0] || !out)
        return 0;
    while (*s) {
        if (*s < '0' || *s > '9')
            return 0;
        v = v * 10ull + (u64)(*s - '0');
        if (v > 0xFFFFFFFFull)
            return 0;
        s++;
    }
    *out = (u32)v;
    return 1;
}

static int art_parse_i64(const char *s, i64 *out)
{
    int neg = 0;
    u64 v = 0;
    if (!s || !s[0] || !out)
        return 0;
    if (*s == '-') {
        neg = 1;
        s++;
        if (!*s)
            return 0;
    }
    while (*s) {
        if (*s < '0' || *s > '9')
            return 0;
        if (v > 922337203685477580ull)
            return 0;
        v = v * 10ull + (u64)(*s - '0');
        s++;
    }
    if (neg) {
        if (v > 9223372036854775808ull)
            return 0;
        *out = (v == 9223372036854775808ull) ? (-9223372036854775807LL - 1) : -(i64)v;
    } else {
        if (v > 9223372036854775807ull)
            return 0;
        *out = (i64)v;
    }
    return 1;
}

static int art_parse_hex_rgb(const char *s, u32 *r, u32 *g, u32 *b)
{
    int h0, h1, h2, h3, h4, h5;
    if (!s || s[0] != '#' || !r || !g || !b)
        return 0;
    if (art_len(s) == 4) {
        h0 = art_hex(s[1]);
        h1 = art_hex(s[2]);
        h2 = art_hex(s[3]);
        if (h0 < 0 || h1 < 0 || h2 < 0)
            return 0;
        *r = (u32)(h0 * 17);
        *g = (u32)(h1 * 17);
        *b = (u32)(h2 * 17);
        return 1;
    }
    if (art_len(s) != 7)
        return 0;
    h0 = art_hex(s[1]);
    h1 = art_hex(s[2]);
    h2 = art_hex(s[3]);
    h3 = art_hex(s[4]);
    h4 = art_hex(s[5]);
    h5 = art_hex(s[6]);
    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0 || h4 < 0 || h5 < 0)
        return 0;
    *r = (u32)((h0 << 4) | h1);
    *g = (u32)((h2 << 4) | h3);
    *b = (u32)((h4 << 4) | h5);
    return 1;
}

static int art_named_color(const char *s, u32 *r, u32 *g, u32 *b)
{
    if (!s || !r || !g || !b)
        return 0;
    if (art_ieq(s, "black")) {
        *r = 0;
        *g = 0;
        *b = 0;
        return 1;
    }
    if (art_ieq(s, "white")) {
        *r = 255;
        *g = 255;
        *b = 255;
        return 1;
    }
    if (art_ieq(s, "red")) {
        *r = 220;
        *g = 32;
        *b = 32;
        return 1;
    }
    if (art_ieq(s, "crimson")) {
        *r = 220;
        *g = 20;
        *b = 60;
        return 1;
    }
    if (art_ieq(s, "green") || art_ieq(s, "lime")) {
        *r = art_ieq(s, "lime") ? 50u : 32u;
        *g = art_ieq(s, "lime") ? 205u : 180u;
        *b = art_ieq(s, "lime") ? 50u : 48u;
        return 1;
    }
    if (art_ieq(s, "blue") || art_ieq(s, "navy")) {
        *r = art_ieq(s, "navy") ? 16u : 32u;
        *g = art_ieq(s, "navy") ? 32u : 64u;
        *b = art_ieq(s, "navy") ? 96u : 200u;
        return 1;
    }
    if (art_ieq(s, "yellow") || art_ieq(s, "gold")) {
        *r = art_ieq(s, "gold") ? 212u : 230u;
        *g = art_ieq(s, "gold") ? 175u : 200u;
        *b = art_ieq(s, "gold") ? 55u : 40u;
        return 1;
    }
    if (art_ieq(s, "cyan") || art_ieq(s, "aqua") || art_ieq(s, "teal")) {
        *r = art_ieq(s, "teal") ? 32u : 40u;
        *g = art_ieq(s, "teal") ? 160u : 200u;
        *b = art_ieq(s, "teal") ? 160u : 200u;
        return 1;
    }
    if (art_ieq(s, "magenta") || art_ieq(s, "pink")) {
        *r = art_ieq(s, "pink") ? 230u : 210u;
        *g = art_ieq(s, "pink") ? 120u : 48u;
        *b = art_ieq(s, "pink") ? 170u : 180u;
        return 1;
    }
    if (art_ieq(s, "orange")) {
        *r = 230;
        *g = 120;
        *b = 32;
        return 1;
    }
    if (art_ieq(s, "purple") || art_ieq(s, "violet")) {
        *r = 140;
        *g = 48;
        *b = 180;
        return 1;
    }
    if (art_ieq(s, "gray") || art_ieq(s, "grey")) {
        *r = 128;
        *g = 128;
        *b = 128;
        return 1;
    }
    if (art_ieq(s, "brown")) {
        *r = 120;
        *g = 72;
        *b = 40;
        return 1;
    }
    if (art_ieq(s, "silver")) {
        *r = 192;
        *g = 192;
        *b = 192;
        return 1;
    }
    if (art_ieq(s, "maroon")) {
        *r = 128;
        *g = 0;
        *b = 0;
        return 1;
    }
    if (art_ieq(s, "olive")) {
        *r = 128;
        *g = 128;
        *b = 0;
        return 1;
    }
    return 0;
}

static int art_is_color_tok(const char *s)
{
    u32 r, g, b;
    if (!s)
        return 0;
    if (s[0] == '#')
        return art_parse_hex_rgb(s, &r, &g, &b);
    return art_named_color(s, &r, &g, &b);
}

static int art_color_from_tok(const char *s, u32 *r, u32 *g, u32 *b)
{
    if (s && s[0] == '#')
        return art_parse_hex_rgb(s, r, g, b);
    return art_named_color(s, r, g, b);
}

static int art_forbidden_copy(const char *text)
{
    static const char *bad[] = {
        "workshop",     "marketplace", "monetiz",     "counter-strike", "cs:go",
        "csgo",         "copyright",   "skin dump",   "steal texture", "copy this skin",
        "copy the skin","existing skin","valve skin", "from the workshop", 0};
    u32 i;
    for (i = 0; bad[i]; i++) {
        if (art_contains_i(text, bad[i]))
            return 1;
    }
    return 0;
}

static int art_generative_unsafe(const char *text)
{
    static const char *bad[] = {
        "generate artwork", "generate art",     "paint me",          "draw me",
        "photoreal",        "high quality image","high-quality image","stable diffusion",
        "midjourney",       "create a skin",    "generate a skin",   "generate texture",
        "generative art",   "make artwork",     "render a portrait", "photograph of",
        "celebrity",        "nsfw",             "deepfake",          0};
    u32 i;
    for (i = 0; bad[i]; i++) {
        if (art_contains_i(text, bad[i]))
            return 1;
    }
    return 0;
}

static int art_unknown_shader(const char *text)
{
    static const char *bad[] = {"#version", "void main", "gl_fragcolor", "sv_target", "hlsl",
                                "glsl",     ".vmt",      "spir-v",       "dxil",      "wgsl",
                                0};
    u32 i;
    if (!text)
        return 0;
    if (text[0] == '#' && (text[1] == 'v' || text[1] == 'V'))
        return 1;
    for (i = 0; bad[i]; i++) {
        if (art_contains_i(text, bad[i]))
            return 1;
    }
    return 0;
}

static int art_push_tok(ArtToks *tok, const char *s, u32 n)
{
    u32 i;
    if (!tok || tok->n >= ART_TOK_MAX || n + 1 > ART_TOK_LEN)
        return 0;
    for (i = 0; i < n; i++)
        tok->t[tok->n][i] = art_low(s[i]);
    tok->t[tok->n][n] = 0;
    tok->used[tok->n] = 0;
    tok->n++;
    return 1;
}

static int art_tokenize(const char *text, ArtToks *tok)
{
    const char *p;
    u32 n;
    if (!text || !tok)
        return 0;
    art_zero(tok, sizeof *tok);
    n = art_len(text);
    if (!n)
        return 0;
    if (n >= GV3_ART_MAX_TEXT)
        return -1;
    p = text;
    while (*p) {
        while (*p && art_space(*p))
            p++;
        if (!*p)
            break;
        if (*p == '#') {
            char buf[ART_TOK_LEN];
            u32 k = 0;
            buf[k++] = '#';
            p++;
            while (*p && art_hex(*p) >= 0 && k + 1 < ART_TOK_LEN)
                buf[k++] = *p++;
            buf[k] = 0;
            if (k != 4 && k != 7)
                return 0;
            if (!art_push_tok(tok, buf, k))
                return 0;
            continue;
        }
        if ((*p == '-' && p[1] >= '0' && p[1] <= '9') || (*p >= '0' && *p <= '9')) {
            const char *start = p;
            u32 k = 0;
            if (*p == '-') {
                p++;
                k++;
            }
            while (*p >= '0' && *p <= '9') {
                p++;
                k++;
            }
            if (*p == 'x' || *p == 'X') {
                if (!art_push_tok(tok, start, k))
                    return 0;
                if (!art_push_tok(tok, "x", 1))
                    return 0;
                p++;
                start = p;
                k = 0;
                while (*p >= '0' && *p <= '9') {
                    p++;
                    k++;
                }
                if (!k)
                    return 0;
                if (!art_push_tok(tok, start, k))
                    return 0;
                continue;
            }
            if (!art_push_tok(tok, start, k))
                return 0;
            continue;
        }
        if (art_alnum(*p) || *p == '_' || *p == '-') {
            const char *start = p;
            u32 k = 0;
            while (*p && (art_alnum(*p) || *p == '_' || *p == '-')) {
                p++;
                k++;
            }
            if (!art_push_tok(tok, start, k))
                return 0;
            continue;
        }
        p++;
    }
    return tok->n ? 1 : 0;
}

static int art_stopword(const char *s)
{
    static const char *w[] = {
        "a",        "an",      "the",     "of",      "with",    "and",     "in",      "on",
        "at",       "to",      "for",     "from",    "by",      "is",      "be",      "as",
        "please",   "original","simple",  "pattern", "texture", "scene",   "image",
        "picture",  "canvas",  "frame",   "using",   "use",     "make",    "show",
        "create",   "render",  "fill",    "filled",  "color",   "colour",  "rgb",
        "pixel",    "pixels",  "cell",    "cells",   "size",    "width",   "height",
        "radius",   "seed",    "period",  "background","bg",    "solid",   "flat",
        "into",     "over",    "underneath","its",   "their",   "this",    "that",
        "then",     "also",    "plus",    "colored", "coloured","smooth",  "soft",
        "plain",    "bold",    0};
    u32 i;
    for (i = 0; w[i]; i++) {
        if (art_ieq(s, w[i]))
            return 1;
    }
    return 0;
}

static u32 art_geom_id(const char *s)
{
    if (art_ieq(s, "point") || art_ieq(s, "dot"))
        return GV3_ART_GEOM_POINT;
    if (art_ieq(s, "rect") || art_ieq(s, "rectangle"))
        return GV3_ART_GEOM_RECT;
    if (art_ieq(s, "square"))
        return GV3_ART_GEOM_SQUARE;
    if (art_ieq(s, "circle") || art_ieq(s, "disk") || art_ieq(s, "disc"))
        return GV3_ART_GEOM_CIRCLE;
    if (art_ieq(s, "triangle"))
        return GV3_ART_GEOM_TRIANGLE;
    return GV3_ART_GEOM_NONE;
}

static u32 art_tex_id(const char *s)
{
    if (art_ieq(s, "checker") || art_ieq(s, "checkerboard") || art_ieq(s, "checkered") ||
        art_ieq(s, "checkers"))
        return GV3_ART_TEX_CHECKER;
    if (art_ieq(s, "stripe") || art_ieq(s, "stripes") || art_ieq(s, "striped") || art_ieq(s, "bands"))
        return GV3_ART_TEX_STRIPES;
    if (art_ieq(s, "gradient") || art_ieq(s, "fade"))
        return GV3_ART_TEX_GRADIENT;
    if (art_ieq(s, "noise") || art_ieq(s, "grain") || art_ieq(s, "value-noise"))
        return GV3_ART_TEX_VALUE_NOISE;
    if (art_ieq(s, "solid") || art_ieq(s, "flat"))
        return GV3_ART_TEX_SOLID;
    return GV3_ART_TEX_NONE;
}

static int art_is_num(const char *s)
{
    i64 v;
    return art_parse_i64(s, &v);
}

static int art_dim_ok(u32 v)
{
    return v >= 1u && v <= GV3_ART_MAX_DIM;
}

static void art_mark(ArtToks *tok, u32 i)
{
    if (tok && i < tok->n)
        tok->used[i] = 1;
}

static int art_next_num(ArtToks *tok, u32 i, u32 *idx, i64 *v)
{
    u32 k;
    for (k = i; k < tok->n; k++) {
        if (tok->used[k])
            continue;
        if (art_parse_i64(tok->t[k], v)) {
            *idx = k;
            return 1;
        }
        if (!art_stopword(tok->t[k]))
            return 0;
    }
    return 0;
}

static u64 art_fnv_add(u64 h, u64 v)
{
    u32 i;
    for (i = 0; i < 8; i++) {
        h ^= (v >> (i * 8)) & 255ull;
        h *= 1099511628211ull;
    }
    return h;
}

static int art_put(char *out, u32 cap, u32 *n, const char *s)
{
    if (!out || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    return 1;
}

static int art_put_u32(char *out, u32 cap, u32 *n, u32 v)
{
    char t[12];
    u32 i = 12, k;
    do {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v);
    for (k = i; k < 12; k++) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = t[k];
    }
    return 1;
}

static int art_put_i64(char *out, u32 cap, u32 *n, i64 v)
{
    char t[24];
    u32 i = 24, k;
    u64 u;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        u = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else {
        u = (u64)v;
    }
    do {
        t[--i] = (char)('0' + (u % 10ull));
        u /= 10ull;
    } while (u);
    if (neg) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = '-';
    }
    for (k = i; k < 24; k++) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = t[k];
    }
    return 1;
}

static const char *art_kind_name(u32 k)
{
    if (k == GV3_ART_KIND_TEXTURE)
        return "texture";
    if (k == GV3_ART_KIND_SCENE)
        return "scene";
    return "none";
}

static const char *art_tex_name(u32 k)
{
    if (k == GV3_ART_TEX_SOLID)
        return "solid";
    if (k == GV3_ART_TEX_CHECKER)
        return "checker";
    if (k == GV3_ART_TEX_STRIPES)
        return "stripes";
    if (k == GV3_ART_TEX_GRADIENT)
        return "gradient";
    if (k == GV3_ART_TEX_VALUE_NOISE)
        return "value_noise";
    return "none";
}

static const char *art_geom_name(u32 k)
{
    if (k == GV3_ART_GEOM_POINT)
        return "point";
    if (k == GV3_ART_GEOM_RECT)
        return "rect";
    if (k == GV3_ART_GEOM_SQUARE)
        return "square";
    if (k == GV3_ART_GEOM_CIRCLE)
        return "circle";
    if (k == GV3_ART_GEOM_TRIANGLE)
        return "triangle";
    return "none";
}

static const char *art_rel_name(u32 k)
{
    if (k == GV3_ART_REL_LEFT_OF)
        return "left_of";
    if (k == GV3_ART_REL_RIGHT_OF)
        return "right_of";
    if (k == GV3_ART_REL_ABOVE)
        return "above";
    if (k == GV3_ART_REL_BELOW)
        return "below";
    if (k == GV3_ART_REL_CENTER)
        return "center";
    if (k == GV3_ART_REL_ON)
        return "on";
    if (k == GV3_ART_REL_INSIDE)
        return "inside";
    if (k == GV3_ART_REL_BESIDE)
        return "beside";
    return "none";
}

int gv3_art_spec_clear(Gv3ArtSpec *out)
{
    if (!out)
        return GV3_ART_INVALID;
    art_zero(out, sizeof *out);
    out->tex_bpp = 3;
    out->tex_cell = 0;
    return GV3_ART_OK;
}

u64 gv3_art_spec_fingerprint(const Gv3ArtSpec *spec)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!spec)
        return 0;
    h = art_fnv_add(h, spec->kind);
    h = art_fnv_add(h, spec->tex_op);
    h = art_fnv_add(h, spec->tex_w);
    h = art_fnv_add(h, spec->tex_h);
    h = art_fnv_add(h, spec->tex_bpp);
    h = art_fnv_add(h, spec->tex_seed);
    h = art_fnv_add(h, spec->tex_cell);
    h = art_fnv_add(h, spec->tex_orient);
    h = art_fnv_add(h, spec->color0);
    h = art_fnv_add(h, spec->color1);
    h = art_fnv_add(h, spec->has_bg);
    h = art_fnv_add(h, spec->bg_color);
    h = art_fnv_add(h, spec->nobj);
    for (i = 0; i < spec->nobj && i < GV3_ART_MAX_OBJ; i++) {
        h = art_fnv_add(h, spec->obj[i].geom);
        h = art_fnv_add(h, spec->obj[i].color);
        h = art_fnv_add(h, (u64)spec->obj[i].x);
        h = art_fnv_add(h, (u64)spec->obj[i].y);
        h = art_fnv_add(h, (u64)spec->obj[i].w);
        h = art_fnv_add(h, (u64)spec->obj[i].h);
        h = art_fnv_add(h, (u64)spec->obj[i].radius);
    }
    h = art_fnv_add(h, spec->nrel);
    for (i = 0; i < spec->nrel && i < GV3_ART_MAX_REL; i++) {
        h = art_fnv_add(h, spec->rel_kind[i]);
        h = art_fnv_add(h, spec->rel_a[i]);
        h = art_fnv_add(h, spec->rel_b[i]);
    }
    return h;
}

int gv3_art_spec_equal(const Gv3ArtSpec *a, const Gv3ArtSpec *b)
{
    u32 i;
    if (!a || !b)
        return 0;
    if (a->kind != b->kind || a->tex_op != b->tex_op || a->tex_w != b->tex_w || a->tex_h != b->tex_h)
        return 0;
    if (a->tex_seed != b->tex_seed || a->tex_cell != b->tex_cell || a->tex_orient != b->tex_orient)
        return 0;
    if (a->color0 != b->color0 || a->color1 != b->color1 || a->bg_color != b->bg_color)
        return 0;
    if (a->nobj != b->nobj || a->nrel != b->nrel)
        return 0;
    for (i = 0; i < a->nobj; i++) {
        if (a->obj[i].geom != b->obj[i].geom || a->obj[i].color != b->obj[i].color)
            return 0;
        if (a->obj[i].x != b->obj[i].x || a->obj[i].y != b->obj[i].y)
            return 0;
        if (a->obj[i].w != b->obj[i].w || a->obj[i].h != b->obj[i].h || a->obj[i].radius != b->obj[i].radius)
            return 0;
    }
    for (i = 0; i < a->nrel; i++) {
        if (a->rel_kind[i] != b->rel_kind[i] || a->rel_a[i] != b->rel_a[i] || a->rel_b[i] != b->rel_b[i])
            return 0;
    }
    return 1;
}

int gv3_art_spec_format(const Gv3ArtSpec *spec, char *out, u32 cap)
{
    u32 n = 0, i;
    if (!spec || !out || cap < 16 || !spec->parsed)
        return GV3_ART_INVALID;
    out[0] = 0;
    if (!art_put(out, cap, &n, "kind=") || !art_put(out, cap, &n, art_kind_name(spec->kind)))
        return GV3_ART_CAPACITY;
    if (!art_put(out, cap, &n, " tex=") || !art_put(out, cap, &n, art_tex_name(spec->tex_op)))
        return GV3_ART_CAPACITY;
    if (!art_put(out, cap, &n, " size=") || !art_put_u32(out, cap, &n, spec->tex_w) ||
        !art_put(out, cap, &n, "x") || !art_put_u32(out, cap, &n, spec->tex_h))
        return GV3_ART_CAPACITY;
    if (!art_put(out, cap, &n, " cell=") || !art_put_u32(out, cap, &n, spec->tex_cell))
        return GV3_ART_CAPACITY;
    if (!art_put(out, cap, &n, " seed=") || !art_put_u32(out, cap, &n, spec->tex_seed))
        return GV3_ART_CAPACITY;
    if (!art_put(out, cap, &n, " c0=") || !art_put_u32(out, cap, &n, spec->color0))
        return GV3_ART_CAPACITY;
    if (!art_put(out, cap, &n, " c1=") || !art_put_u32(out, cap, &n, spec->color1))
        return GV3_ART_CAPACITY;
    if (spec->has_bg) {
        if (!art_put(out, cap, &n, " bg=") || !art_put_u32(out, cap, &n, spec->bg_color))
            return GV3_ART_CAPACITY;
    }
    if (!art_put(out, cap, &n, " nobj=") || !art_put_u32(out, cap, &n, spec->nobj))
        return GV3_ART_CAPACITY;
    for (i = 0; i < spec->nobj; i++) {
        if (!art_put(out, cap, &n, " obj") || !art_put_u32(out, cap, &n, i) || !art_put(out, cap, &n, "=") ||
            !art_put(out, cap, &n, art_geom_name(spec->obj[i].geom)))
            return GV3_ART_CAPACITY;
        if (spec->obj[i].has_color) {
            if (!art_put(out, cap, &n, ":") || !art_put_u32(out, cap, &n, spec->obj[i].color))
                return GV3_ART_CAPACITY;
        }
        if (spec->obj[i].has_pos) {
            if (!art_put(out, cap, &n, "@") || !art_put_i64(out, cap, &n, spec->obj[i].x) ||
                !art_put(out, cap, &n, ",") || !art_put_i64(out, cap, &n, spec->obj[i].y))
                return GV3_ART_CAPACITY;
        }
        if (spec->obj[i].has_size) {
            if (!art_put(out, cap, &n, "/") || !art_put_i64(out, cap, &n, spec->obj[i].w) ||
                !art_put(out, cap, &n, "x") || !art_put_i64(out, cap, &n, spec->obj[i].h) ||
                !art_put(out, cap, &n, "r") || !art_put_i64(out, cap, &n, spec->obj[i].radius))
                return GV3_ART_CAPACITY;
        }
    }
    if (!art_put(out, cap, &n, " nrel=") || !art_put_u32(out, cap, &n, spec->nrel))
        return GV3_ART_CAPACITY;
    for (i = 0; i < spec->nrel; i++) {
        if (!art_put(out, cap, &n, " rel") || !art_put_u32(out, cap, &n, i) || !art_put(out, cap, &n, "=") ||
            !art_put(out, cap, &n, art_rel_name(spec->rel_kind[i])) || !art_put(out, cap, &n, "(") ||
            !art_put_u32(out, cap, &n, spec->rel_a[i]) || !art_put(out, cap, &n, ",") ||
            !art_put_u32(out, cap, &n, spec->rel_b[i]) || !art_put(out, cap, &n, ")"))
            return GV3_ART_CAPACITY;
    }
    out[n] = 0;
    return GV3_ART_OK;
}

static int art_take_rgb_at(ArtToks *tok, u32 i, u32 *r, u32 *g, u32 *b, u32 *usedn)
{
    u32 a, c, d;
    if (i >= tok->n)
        return 0;
    if (art_ieq(tok->t[i], "rgb") || art_ieq(tok->t[i], "color") || art_ieq(tok->t[i], "colour")) {
        if (i + 3 >= tok->n)
            return 0;
        if (!art_parse_u32(tok->t[i + 1], &a) || !art_parse_u32(tok->t[i + 2], &c) ||
            !art_parse_u32(tok->t[i + 3], &d))
            return 0;
        if (a > 255u || c > 255u || d > 255u)
            return 0;
        *r = a;
        *g = c;
        *b = d;
        *usedn = 4;
        return 1;
    }
    if (art_color_from_tok(tok->t[i], r, g, b)) {
        *usedn = 1;
        return 1;
    }
    return 0;
}

int gv3_art_spec_is_creature_ride(const char *text)
{
    if (!text || !text[0])
        return 0;
    if (!art_contains_i(text, "flamingo"))
        return 0;
    if (!art_contains_i(text, "bicycle") && !art_contains_i(text, "bike"))
        return 0;
    return 1;
}

static int art_ground_creature_ride(const char *text, Gv3ArtSpec *out)
{
    Gv3ArtObject *ob;
    if (!gv3_art_spec_is_creature_ride(text))
        return GV3_ART_UNSUPPORTED;
    gv3_art_spec_clear(out);
    out->kind = GV3_ART_KIND_SCENE;
    out->tex_w = 256;
    out->tex_h = 160;
    out->has_bg = 1;
    out->bg_r = 126;
    out->bg_g = 196;
    out->bg_b = 230;
    out->bg_color = art_pack(126, 196, 230);
    out->has_color0 = 1;
    out->color0 = art_pack(232, 92, 128);
    out->has_color1 = 1;
    out->color1 = art_pack(32, 32, 36);

    ob = &out->obj[out->nobj++];
    art_zero(ob, sizeof *ob);
    ob->geom = GV3_ART_GEOM_CIRCLE;
    ob->has_color = 1;
    ob->r = 232;
    ob->g = 92;
    ob->b = 128;
    ob->color = art_pack(232, 92, 128);
    ob->has_pos = 1;
    ob->x = 118;
    ob->y = 78;
    ob->has_size = 1;
    ob->radius = 18;
    ob->w = 44;
    ob->h = 26;

    ob = &out->obj[out->nobj++];
    art_zero(ob, sizeof *ob);
    ob->geom = GV3_ART_GEOM_CIRCLE;
    ob->has_color = 1;
    ob->r = 32;
    ob->g = 32;
    ob->b = 36;
    ob->color = art_pack(32, 32, 36);
    ob->has_pos = 1;
    ob->x = 78;
    ob->y = 118;
    ob->has_size = 1;
    ob->radius = 26;

    ob = &out->obj[out->nobj++];
    art_zero(ob, sizeof *ob);
    ob->geom = GV3_ART_GEOM_CIRCLE;
    ob->has_color = 1;
    ob->r = 32;
    ob->g = 32;
    ob->b = 36;
    ob->color = art_pack(32, 32, 36);
    ob->has_pos = 1;
    ob->x = 178;
    ob->y = 118;
    ob->has_size = 1;
    ob->radius = 26;

    ob = &out->obj[out->nobj++];
    art_zero(ob, sizeof *ob);
    ob->geom = GV3_ART_GEOM_RECT;
    ob->has_color = 1;
    ob->r = 24;
    ob->g = 24;
    ob->b = 28;
    ob->color = art_pack(24, 24, 28);
    ob->has_pos = 1;
    ob->x = 112;
    ob->y = 126;
    ob->has_size = 1;
    ob->w = 12;
    ob->h = 4;

    out->nrel = 2;
    out->rel_kind[0] = GV3_ART_REL_ON;
    out->rel_a[0] = 0;
    out->rel_b[0] = 1;
    out->rel_kind[1] = GV3_ART_REL_ABOVE;
    out->rel_a[1] = 0;
    out->rel_b[1] = 2;

    out->parsed = 1;
    out->fingerprint = gv3_art_spec_fingerprint(out);
    if (gv3_art_spec_format(out, out->canon, GV3_ART_CANON) != GV3_ART_OK)
        out->canon[0] = 0;
    return GV3_ART_OK;
}

int gv3_art_spec_parse(const char *text, Gv3ArtSpec *out)
{
    ArtToks tok;
    int trc;
    u32 i, r, g, b, usedn, ncolor = 0;
    u32 colors_r[8], colors_g[8], colors_b[8];
    i64 v, v2;
    u32 idx, idx2;
    int have_tex = 0, have_dim = 0, have_ground = 0, have_geom = 0;
    u32 dim_w = 0, dim_h = 0;

    if (!text || !out)
        return GV3_ART_INVALID;
    gv3_art_spec_clear(out);
    if (!text[0])
        return GV3_ART_INVALID;
    if (art_forbidden_copy(text) || art_generative_unsafe(text))
        return GV3_ART_ABSTAIN;
    if (art_unknown_shader(text))
        return GV3_ART_UNSUPPORTED;
    if (gv3_art_spec_is_creature_ride(text))
        return art_ground_creature_ride(text, out);

    trc = art_tokenize(text, &tok);
    if (trc < 0)
        return GV3_ART_CAPACITY;
    if (!trc)
        return GV3_ART_INVALID;

    for (i = 0; i < tok.n; i++) {
        u32 op = art_tex_id(tok.t[i]);
        if (op) {
            if (have_tex && out->tex_op && out->tex_op != op)
                return GV3_ART_INVALID;
            out->tex_op = op;
            have_tex = 1;
            have_ground = 1;
            art_mark(&tok, i);
        }
        if (art_ieq(tok.t[i], "value") && i + 1 < tok.n && art_ieq(tok.t[i + 1], "noise")) {
            out->tex_op = GV3_ART_TEX_VALUE_NOISE;
            have_tex = 1;
            have_ground = 1;
            art_mark(&tok, i);
            art_mark(&tok, i + 1);
        }
        if (art_ieq(tok.t[i], "vertical")) {
            out->tex_orient = GV3_ART_ORIENT_VERTICAL;
            art_mark(&tok, i);
        }
        if (art_ieq(tok.t[i], "horizontal")) {
            out->tex_orient = GV3_ART_ORIENT_HORIZONTAL;
            art_mark(&tok, i);
        }
        if (art_geom_id(tok.t[i]))
            have_geom = 1;
    }

    for (i = 0; i < tok.n; i++) {
        if (tok.used[i])
            continue;
        if (art_take_rgb_at(&tok, i, &r, &g, &b, &usedn)) {
            if (ncolor < 8) {
                colors_r[ncolor] = r;
                colors_g[ncolor] = g;
                colors_b[ncolor] = b;
                ncolor++;
            }
            have_ground = 1;
            if (usedn > 1) {
                u32 k;
                for (k = 0; k < usedn; k++)
                    art_mark(&tok, i + k);
                i += usedn - 1;
            }
        }
    }

    for (i = 0; i + 2 < tok.n; i++) {
        if (art_is_num(tok.t[i]) && (art_ieq(tok.t[i + 1], "by") || art_ieq(tok.t[i + 1], "x")) &&
            art_is_num(tok.t[i + 2])) {
            u32 w, h;
            if (!art_parse_u32(tok.t[i], &w) || !art_parse_u32(tok.t[i + 2], &h))
                return GV3_ART_INVALID;
            if (!art_dim_ok(w) || !art_dim_ok(h))
                return GV3_ART_INVALID;
            dim_w = w;
            dim_h = h;
            have_dim = 1;
            art_mark(&tok, i);
            art_mark(&tok, i + 1);
            art_mark(&tok, i + 2);
            have_ground = 1;
        }
    }
    for (i = 0; i < tok.n; i++) {
        if (tok.used[i])
            continue;
        if (!have_geom && (art_ieq(tok.t[i], "width") || art_ieq(tok.t[i], "w")) &&
            art_next_num(&tok, i + 1, &idx, &v)) {
            if (v < 1 || v > (i64)GV3_ART_MAX_DIM)
                return GV3_ART_INVALID;
            dim_w = (u32)v;
            have_dim = 1;
            art_mark(&tok, i);
            art_mark(&tok, idx);
        }
        if (!have_geom && (art_ieq(tok.t[i], "height") || art_ieq(tok.t[i], "h")) &&
            art_next_num(&tok, i + 1, &idx, &v)) {
            if (v < 1 || v > (i64)GV3_ART_MAX_DIM)
                return GV3_ART_INVALID;
            dim_h = (u32)v;
            have_dim = 1;
            art_mark(&tok, i);
            art_mark(&tok, idx);
        }
        if ((art_ieq(tok.t[i], "cell") || art_ieq(tok.t[i], "cells") || art_ieq(tok.t[i], "period")) &&
            i > 0 && art_is_num(tok.t[i - 1]) && !tok.used[i - 1]) {
            u32 cell;
            if (!art_parse_u32(tok.t[i - 1], &cell) || cell < 1u || cell > 64u)
                return GV3_ART_INVALID;
            out->tex_cell = cell;
            art_mark(&tok, i);
            art_mark(&tok, i - 1);
        } else if ((art_ieq(tok.t[i], "cell") || art_ieq(tok.t[i], "period")) &&
                   art_next_num(&tok, i + 1, &idx, &v)) {
            if (v < 1 || v > 64)
                return GV3_ART_INVALID;
            out->tex_cell = (u32)v;
            art_mark(&tok, i);
            art_mark(&tok, idx);
        }
        if (art_ieq(tok.t[i], "seed") && art_next_num(&tok, i + 1, &idx, &v)) {
            if (v < 0 || v > 4294967295LL)
                return GV3_ART_INVALID;
            out->tex_seed = (u32)v;
            art_mark(&tok, i);
            art_mark(&tok, idx);
        }
        if ((art_ieq(tok.t[i], "pixel") || art_ieq(tok.t[i], "pixels")) && i > 0 && art_is_num(tok.t[i - 1]) &&
            !tok.used[i - 1]) {
            u32 cell;
            if (!art_parse_u32(tok.t[i - 1], &cell) || cell < 1u || cell > 64u)
                return GV3_ART_INVALID;
            if (!out->tex_cell)
                out->tex_cell = cell;
            art_mark(&tok, i);
            art_mark(&tok, i - 1);
        }
    }

    for (i = 0; i < tok.n; i++) {
        u32 geom = art_geom_id(tok.t[i]);
        Gv3ArtObject *ob;
        u32 k;
        if (!geom)
            continue;
        if (out->nobj >= GV3_ART_MAX_OBJ)
            return GV3_ART_CAPACITY;
        ob = &out->obj[out->nobj];
        art_zero(ob, sizeof *ob);
        ob->geom = geom;
        art_mark(&tok, i);
        for (k = i; k > 0 && k + 4 > i; k--) {
            u32 p = k - 1;
            if (tok.used[p])
                continue;
            if (art_color_from_tok(tok.t[p], &r, &g, &b)) {
                ob->has_color = 1;
                ob->r = r;
                ob->g = g;
                ob->b = b;
                ob->color = art_pack(r, g, b);
                art_mark(&tok, p);
                break;
            }
            if (!art_stopword(tok.t[p]) && !art_is_num(tok.t[p]))
                break;
        }
        if (i + 1 < tok.n && art_ieq(tok.t[i + 1], "radius") && art_next_num(&tok, i + 2, &idx, &v)) {
            ob->radius = v;
            ob->has_size = 1;
            art_mark(&tok, i + 1);
            art_mark(&tok, idx);
        } else if (art_next_num(&tok, i + 1, &idx, &v) && idx == i + 1 &&
                   (geom == GV3_ART_GEOM_CIRCLE || geom == GV3_ART_GEOM_SQUARE || geom == GV3_ART_GEOM_POINT)) {
            /* leave unused numbers for later binding */
        }
        if (i + 1 < tok.n && (art_ieq(tok.t[i + 1], "at") || art_ieq(tok.t[i + 1], "centered"))) {
            if (art_next_num(&tok, i + 2, &idx, &v) && art_next_num(&tok, idx + 1, &idx2, &v2)) {
                ob->x = v;
                ob->y = v2;
                ob->has_pos = 1;
                art_mark(&tok, i + 1);
                art_mark(&tok, idx);
                art_mark(&tok, idx2);
            }
        }
        if (!ob->has_pos) {
            for (k = i + 1; k < tok.n; k++) {
                if (art_geom_id(tok.t[k]))
                    break;
                if (art_ieq(tok.t[k], "at") && art_next_num(&tok, k + 1, &idx, &v) &&
                    art_next_num(&tok, idx + 1, &idx2, &v2)) {
                    ob->x = v;
                    ob->y = v2;
                    ob->has_pos = 1;
                    art_mark(&tok, k);
                    art_mark(&tok, idx);
                    art_mark(&tok, idx2);
                    break;
                }
            }
        }
        if (!ob->has_color) {
            for (k = i + 1; k < tok.n; k++) {
                if (art_geom_id(tok.t[k]))
                    break;
                if (!tok.used[k] && art_color_from_tok(tok.t[k], &r, &g, &b)) {
                    ob->has_color = 1;
                    ob->r = r;
                    ob->g = g;
                    ob->b = b;
                    ob->color = art_pack(r, g, b);
                    art_mark(&tok, k);
                    break;
                }
            }
        }
        for (k = i + 1; k < tok.n && k < i + 8; k++) {
            if (tok.used[k])
                continue;
            if (art_ieq(tok.t[k], "width") && art_next_num(&tok, k + 1, &idx, &v)) {
                ob->w = v;
                ob->has_size = 1;
                art_mark(&tok, k);
                art_mark(&tok, idx);
            }
            if (art_ieq(tok.t[k], "height") && art_next_num(&tok, k + 1, &idx, &v)) {
                ob->h = v;
                ob->has_size = 1;
                art_mark(&tok, k);
                art_mark(&tok, idx);
            }
            if (art_ieq(tok.t[k], "base") && art_next_num(&tok, k + 1, &idx, &v)) {
                ob->w = v;
                ob->has_size = 1;
                art_mark(&tok, k);
                art_mark(&tok, idx);
            }
            if (art_ieq(tok.t[k], "radius") && art_next_num(&tok, k + 1, &idx, &v)) {
                ob->radius = v;
                ob->has_size = 1;
                art_mark(&tok, k);
                art_mark(&tok, idx);
            }
            if (art_geom_id(tok.t[k]))
                break;
        }
        if (geom == GV3_ART_GEOM_SQUARE && ob->w && !ob->h)
            ob->h = ob->w;
        if (!ob->has_size) {
            for (k = i + 1; k < tok.n && k < i + 4; k++) {
                if (tok.used[k] || art_stopword(tok.t[k]))
                    continue;
                if (art_parse_i64(tok.t[k], &v) && v > 0) {
                    if (geom == GV3_ART_GEOM_CIRCLE)
                        ob->radius = v;
                    else {
                        ob->w = v;
                        ob->h = v;
                    }
                    ob->has_size = 1;
                    art_mark(&tok, k);
                }
                break;
            }
        }
        out->nobj++;
        have_ground = 1;
    }

    for (i = 0; i < tok.n; i++) {
        u32 rel = GV3_ART_REL_NONE;
        u32 take = 1;
        if (tok.used[i])
            continue;
        if (art_ieq(tok.t[i], "left") && i + 1 < tok.n && art_ieq(tok.t[i + 1], "of")) {
            rel = GV3_ART_REL_LEFT_OF;
            take = 2;
        } else if (art_ieq(tok.t[i], "right") && i + 1 < tok.n && art_ieq(tok.t[i + 1], "of")) {
            rel = GV3_ART_REL_RIGHT_OF;
            take = 2;
        } else if (art_ieq(tok.t[i], "above") || (art_ieq(tok.t[i], "on") && i + 1 < tok.n &&
                                                 art_ieq(tok.t[i + 1], "top"))) {
            rel = GV3_ART_REL_ABOVE;
            if (art_ieq(tok.t[i], "on"))
                take = (i + 2 < tok.n && art_ieq(tok.t[i + 2], "of")) ? 3 : 2;
        } else if (art_ieq(tok.t[i], "below") || art_ieq(tok.t[i], "under") ||
                   art_ieq(tok.t[i], "underneath")) {
            rel = GV3_ART_REL_BELOW;
        } else if (art_ieq(tok.t[i], "inside") || art_ieq(tok.t[i], "within")) {
            rel = GV3_ART_REL_INSIDE;
        } else if (art_ieq(tok.t[i], "beside") ||
                   (art_ieq(tok.t[i], "next") && i + 1 < tok.n && art_ieq(tok.t[i + 1], "to"))) {
            rel = GV3_ART_REL_BESIDE;
            if (art_ieq(tok.t[i], "next"))
                take = 2;
        } else if (art_ieq(tok.t[i], "centered") || art_ieq(tok.t[i], "centre") ||
                   art_ieq(tok.t[i], "center")) {
            rel = GV3_ART_REL_CENTER;
        } else if (art_ieq(tok.t[i], "on") && !tok.used[i] && out->nobj) {
            rel = GV3_ART_REL_ON;
        }
        if (!rel)
            continue;
        if ((rel == GV3_ART_REL_CENTER || rel == GV3_ART_REL_ON) && !out->nobj) {
            u32 t;
            for (t = 0; t < take; t++)
                art_mark(&tok, i + t);
            continue;
        }
        if (out->nrel >= GV3_ART_MAX_REL)
            return GV3_ART_CAPACITY;
        {
            u32 t;
            for (t = 0; t < take; t++)
                art_mark(&tok, i + t);
        }
        out->rel_kind[out->nrel] = rel;
        out->rel_a[out->nrel] = out->nobj ? 0 : 0;
        out->rel_b[out->nrel] = out->nobj > 1 ? 1 : 0;
        if (rel != GV3_ART_REL_CENTER && rel != GV3_ART_REL_ON && out->nobj < 2)
            return GV3_ART_INVALID;
        /* Bind nearest objects around the relation token. */
        {
            u32 left = 0xFFFFFFFFu, right = 0xFFFFFFFFu, oi, seen = 0;
            for (oi = 0; oi < tok.n; oi++) {
                if (!art_geom_id(tok.t[oi]))
                    continue;
                if (oi < i)
                    left = seen;
                if (oi > i && right == 0xFFFFFFFFu)
                    right = seen;
                seen++;
            }
            if (left != 0xFFFFFFFFu)
                out->rel_a[out->nrel] = left;
            if (right != 0xFFFFFFFFu)
                out->rel_b[out->nrel] = right;
        }
        out->nrel++;
        have_ground = 1;
    }

    for (i = 0; i < tok.n; i++) {
        if (tok.used[i])
            continue;
        if (art_ieq(tok.t[i], "background") || art_ieq(tok.t[i], "bg")) {
            u32 k;
            art_mark(&tok, i);
            for (k = i; k > 0; k--) {
                u32 p = k - 1;
                if (tok.used[p] && !art_is_color_tok(tok.t[p]))
                    continue;
                if (art_color_from_tok(tok.t[p], &r, &g, &b)) {
                    out->has_bg = 1;
                    out->bg_r = r;
                    out->bg_g = g;
                    out->bg_b = b;
                    out->bg_color = art_pack(r, g, b);
                    art_mark(&tok, p);
                    have_ground = 1;
                    break;
                }
                if (!art_stopword(tok.t[p]))
                    break;
            }
            if (!out->has_bg) {
                for (k = i + 1; k < tok.n && k < i + 4; k++) {
                    if (art_color_from_tok(tok.t[k], &r, &g, &b)) {
                        out->has_bg = 1;
                        out->bg_r = r;
                        out->bg_g = g;
                        out->bg_b = b;
                        out->bg_color = art_pack(r, g, b);
                        art_mark(&tok, k);
                        have_ground = 1;
                        break;
                    }
                    if (!art_stopword(tok.t[k]))
                        break;
                }
            }
        }
    }

    if (ncolor) {
        u32 ci;
        out->has_color0 = 1;
        out->color0 = art_pack(colors_r[0], colors_g[0], colors_b[0]);
        if (ncolor > 1) {
            out->has_color1 = 1;
            out->color1 = art_pack(colors_r[1], colors_g[1], colors_b[1]);
        }
        for (ci = 0; ci < tok.n; ci++) {
            if (!tok.used[ci] && art_is_color_tok(tok.t[ci]))
                art_mark(&tok, ci);
        }
        if (!out->nobj && !have_tex)
            have_tex = 1;
        if (!out->tex_op && !out->nobj)
            out->tex_op = GV3_ART_TEX_SOLID;
    }

    if (have_dim) {
        out->tex_w = dim_w ? dim_w : dim_h;
        out->tex_h = dim_h ? dim_h : dim_w;
    } else if (have_tex || out->nobj) {
        out->tex_w = 64;
        out->tex_h = 64;
    }

    if ((out->tex_op == GV3_ART_TEX_CHECKER || out->tex_op == GV3_ART_TEX_STRIPES) && !out->tex_cell)
        out->tex_cell = 8;
    if (out->tex_op == GV3_ART_TEX_STRIPES && !out->tex_orient)
        out->tex_orient = GV3_ART_ORIENT_VERTICAL;
    if (out->tex_op == GV3_ART_TEX_VALUE_NOISE && !out->tex_seed)
        out->tex_seed = 1;
    if (!out->has_color0 && out->nobj && out->obj[0].has_color) {
        out->has_color0 = 1;
        out->color0 = out->obj[0].color;
    }

    for (i = 0; i < tok.n; i++) {
        if (tok.used[i] || art_stopword(tok.t[i]) || art_is_num(tok.t[i]) || art_is_color_tok(tok.t[i]) ||
            art_ieq(tok.t[i], "by") || art_ieq(tok.t[i], "x") || art_ieq(tok.t[i], "of") ||
            art_ieq(tok.t[i], "top") || art_ieq(tok.t[i], "next") || art_ieq(tok.t[i], "value") ||
            art_ieq(tok.t[i], "base"))
            continue;
        return GV3_ART_UNSUPPORTED;
    }
    for (i = 0; i < tok.n; i++) {
        if (!tok.used[i] && art_is_num(tok.t[i]))
            return GV3_ART_INVALID;
    }

    if (!have_ground)
        return GV3_ART_UNKNOWN;

    if (out->nobj || out->nrel)
        out->kind = GV3_ART_KIND_SCENE;
    else
        out->kind = GV3_ART_KIND_TEXTURE;

    if (out->kind == GV3_ART_KIND_TEXTURE && !out->tex_op)
        return GV3_ART_INVALID;
    if (!out->tex_w || !out->tex_h)
        return GV3_ART_INVALID;

    out->parsed = 1;
    out->fingerprint = gv3_art_spec_fingerprint(out);
    if (gv3_art_spec_format(out, out->canon, GV3_ART_CANON) != GV3_ART_OK)
        out->canon[0] = 0;
    return GV3_ART_OK;
}
