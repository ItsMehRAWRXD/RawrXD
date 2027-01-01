/* Hierarchical original scene representation. Kernel32 only, no CRT.
   Nested textual specs and structured node tables become a validated tree.
*/
#include "gv3_scene.h"

typedef struct {
    const char *s;
    u32 i;
    u32 n;
} ScnCur;

static void scn_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void scn_copy(void *d, const void *s, u64 n)
{
    u8 *dd = (u8 *)d;
    const u8 *ss = (const u8 *)s;
    while (n--)
        *dd++ = *ss++;
}

static u32 scn_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int scn_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static char scn_low(int c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return (char)c;
}

static int scn_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && scn_low(*a) == scn_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int scn_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static int scn_ident0(int c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static int scn_ident(int c)
{
    return scn_ident0(c) || (c >= '0' && c <= '9');
}

static int scn_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int scn_hex(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int scn_name_ok(const char *name)
{
    u32 i, n;
    if (!name || !name[0])
        return 0;
    n = scn_len(name);
    if (n >= GV3_SCENE_MAX_NAME)
        return 0;
    if (!scn_ident0((unsigned char)name[0]))
        return 0;
    for (i = 1; i < n; i++) {
        if (!scn_ident((unsigned char)name[i]))
            return 0;
    }
    return 1;
}

static int scn_leaf(u32 kind)
{
    return kind == GV3_SCENE_KIND_SHAPE || kind == GV3_SCENE_KIND_TEXTURE;
}

static int scn_container(u32 kind)
{
    return kind == GV3_SCENE_KIND_GROUP || kind == GV3_SCENE_KIND_TRANSFORM;
}

static int scn_kind_ok(u32 kind)
{
    return kind == GV3_SCENE_KIND_GROUP || kind == GV3_SCENE_KIND_SHAPE ||
           kind == GV3_SCENE_KIND_TEXTURE || kind == GV3_SCENE_KIND_TRANSFORM;
}

static int scn_geom_ok(u32 geom)
{
    return geom >= GV3_SCENE_GEOM_POINT && geom <= GV3_SCENE_GEOM_LINE;
}

static int scn_tex_ok(u32 op)
{
    return op >= GV3_SCENE_TEX_SOLID && op <= GV3_SCENE_TEX_NOISE;
}

static int scn_off_ok(i64 v)
{
    return v >= -1048576 && v <= 1048576;
}

static int scn_xform_ok(const Gv3SceneXform *x)
{
    if (!x)
        return 0;
    if (!scn_off_ok(x->tx) || !scn_off_ok(x->ty))
        return 0;
    if (x->sx == 0 || x->sy == 0)
        return 0;
    if (x->sx < -65536 || x->sx > 65536 || x->sy < -65536 || x->sy > 65536)
        return 0;
    if (x->rot < -3600 || x->rot > 3600)
        return 0;
    return 1;
}

static void scn_xform_default(Gv3SceneXform *x)
{
    x->tx = 0;
    x->ty = 0;
    x->sx = GV3_SCENE_SCALE_ONE;
    x->sy = GV3_SCENE_SCALE_ONE;
    x->rot = 0;
}

static u64 scn_fnv_byte(u64 h, u8 b)
{
    h ^= (u64)b;
    h *= 1099511628211ull;
    return h;
}

static u64 scn_fnv_u32(u64 h, u32 v)
{
    h = scn_fnv_byte(h, (u8)(v & 255u));
    h = scn_fnv_byte(h, (u8)((v >> 8) & 255u));
    h = scn_fnv_byte(h, (u8)((v >> 16) & 255u));
    h = scn_fnv_byte(h, (u8)((v >> 24) & 255u));
    return h;
}

static u64 scn_fnv_i64(u64 h, i64 v)
{
    u64 u = (u64)v;
    u32 i;
    for (i = 0; i < 8; i++) {
        h = scn_fnv_byte(h, (u8)(u & 255ull));
        u >>= 8;
    }
    return h;
}

static u64 scn_fnv_str(u64 h, const char *s)
{
    u32 i, n;
    n = scn_len(s);
    h = scn_fnv_u32(h, n);
    for (i = 0; i < n; i++)
        h = scn_fnv_byte(h, (u8)s[i]);
    return h;
}

static void scn_skip(ScnCur *c)
{
    if (!c || !c->s)
        return;
    for (;;) {
        while (c->i < c->n && scn_space((unsigned char)c->s[c->i]))
            c->i++;
        if (c->i + 1u < c->n && c->s[c->i] == '/' && c->s[c->i + 1u] == '/') {
            c->i += 2u;
            while (c->i < c->n && c->s[c->i] != '\n')
                c->i++;
            continue;
        }
        break;
    }
}

static int scn_peek(ScnCur *c)
{
    scn_skip(c);
    if (!c || c->i >= c->n)
        return 0;
    return (unsigned char)c->s[c->i];
}

static int scn_eat(ScnCur *c, int ch)
{
    if (scn_peek(c) != ch)
        return 0;
    c->i++;
    return 1;
}

static int scn_read_ident(ScnCur *c, char *out, u32 cap)
{
    u32 n = 0;
    int ch;
    if (!c || !out || cap < 2u)
        return 0;
    scn_skip(c);
    if (c->i >= c->n || !scn_ident0((unsigned char)c->s[c->i]))
        return 0;
    while (c->i < c->n) {
        ch = (unsigned char)c->s[c->i];
        if (!scn_ident(ch))
            break;
        if (n + 1u >= cap)
            return -1;
        out[n++] = (char)ch;
        c->i++;
    }
    out[n] = 0;
    return n > 0u ? 1 : 0;
}

static int scn_read_raw(ScnCur *c, char *out, u32 cap)
{
    u32 n = 0;
    int ch;
    if (!c || !out || cap < 2u)
        return 0;
    scn_skip(c);
    if (c->i >= c->n)
        return 0;
    ch = (unsigned char)c->s[c->i];
    if (scn_space(ch) || ch == '{' || ch == '}' || ch == '=')
        return 0;
    while (c->i < c->n) {
        ch = (unsigned char)c->s[c->i];
        if (scn_space(ch) || ch == '{' || ch == '}' || ch == '=')
            break;
        if (n + 1u >= cap)
            return -1;
        out[n++] = (char)ch;
        c->i++;
    }
    out[n] = 0;
    return n > 0u ? 1 : 0;
}

static int scn_parse_u32(const char *s, u32 *out)
{
    u64 v = 0;
    if (!s || !s[0] || !out)
        return 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        if (!s[0])
            return 0;
        while (*s) {
            int h = scn_hex((unsigned char)*s);
            if (h < 0)
                return 0;
            if (v > 0x0FFFFFFFull)
                return 0;
            v = (v << 4) | (u64)h;
            s++;
        }
        *out = (u32)v;
        return 1;
    }
    while (*s) {
        if (!scn_digit((unsigned char)*s))
            return 0;
        v = v * 10ull + (u64)(*s - '0');
        if (v > 0xFFFFFFFFull)
            return 0;
        s++;
    }
    *out = (u32)v;
    return 1;
}

static int scn_parse_i64(const char *s, i64 *out)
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
        if (!scn_digit((unsigned char)*s))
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

static int scn_parse_color(const char *s, u32 *out)
{
    int h0, h1, h2, h3, h4, h5;
    u32 v, r, g, b;
    if (!s || !s[0] || !out)
        return 0;
    if (s[0] == '#') {
        if (scn_len(s) == 4u) {
            h0 = scn_hex((unsigned char)s[1]);
            h1 = scn_hex((unsigned char)s[2]);
            h2 = scn_hex((unsigned char)s[3]);
            if (h0 < 0 || h1 < 0 || h2 < 0)
                return 0;
            *out = ((u32)(h0 * 17) << 16) | ((u32)(h1 * 17) << 8) | (u32)(h2 * 17);
            return 1;
        }
        if (scn_len(s) != 7u)
            return 0;
        h0 = scn_hex((unsigned char)s[1]);
        h1 = scn_hex((unsigned char)s[2]);
        h2 = scn_hex((unsigned char)s[3]);
        h3 = scn_hex((unsigned char)s[4]);
        h4 = scn_hex((unsigned char)s[5]);
        h5 = scn_hex((unsigned char)s[6]);
        if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0 || h4 < 0 || h5 < 0)
            return 0;
        r = (u32)((h0 << 4) | h1);
        g = (u32)((h2 << 4) | h3);
        b = (u32)((h4 << 4) | h5);
        *out = (r << 16) | (g << 8) | b;
        return 1;
    }
    if (!scn_parse_u32(s, &v))
        return 0;
    *out = v & 0x00FFFFFFu;
    return 1;
}

static int scn_geom_from(const char *s, u32 *out)
{
    if (!s || !out)
        return 0;
    if (scn_ieq(s, "point"))
        *out = GV3_SCENE_GEOM_POINT;
    else if (scn_ieq(s, "rect") || scn_ieq(s, "rectangle"))
        *out = GV3_SCENE_GEOM_RECT;
    else if (scn_ieq(s, "square"))
        *out = GV3_SCENE_GEOM_SQUARE;
    else if (scn_ieq(s, "circle"))
        *out = GV3_SCENE_GEOM_CIRCLE;
    else if (scn_ieq(s, "triangle"))
        *out = GV3_SCENE_GEOM_TRIANGLE;
    else if (scn_ieq(s, "ellipse") || scn_ieq(s, "oval"))
        *out = GV3_SCENE_GEOM_ELLIPSE;
    else if (scn_ieq(s, "line") || scn_ieq(s, "segment"))
        *out = GV3_SCENE_GEOM_LINE;
    else
        return 0;
    return 1;
}

static int scn_tex_from(const char *s, u32 *out)
{
    if (!s || !out)
        return 0;
    if (scn_ieq(s, "solid"))
        *out = GV3_SCENE_TEX_SOLID;
    else if (scn_ieq(s, "checker") || scn_ieq(s, "checkerboard"))
        *out = GV3_SCENE_TEX_CHECKER;
    else if (scn_ieq(s, "stripes"))
        *out = GV3_SCENE_TEX_STRIPES;
    else if (scn_ieq(s, "gradient"))
        *out = GV3_SCENE_TEX_GRADIENT;
    else if (scn_ieq(s, "noise") || scn_ieq(s, "value_noise"))
        *out = GV3_SCENE_TEX_NOISE;
    else
        return 0;
    return 1;
}

static int scn_kind_from(const char *s, u32 *out)
{
    if (!s || !out)
        return 0;
    if (scn_ieq(s, "group") || scn_ieq(s, "scene"))
        *out = GV3_SCENE_KIND_GROUP;
    else if (scn_ieq(s, "shape"))
        *out = GV3_SCENE_KIND_SHAPE;
    else if (scn_ieq(s, "texture"))
        *out = GV3_SCENE_KIND_TEXTURE;
    else if (scn_ieq(s, "transform") || scn_ieq(s, "xform"))
        *out = GV3_SCENE_KIND_TRANSFORM;
    else
        return 0;
    return 1;
}

const char *gv3_scene_kind_name(u32 kind)
{
    if (kind == GV3_SCENE_KIND_GROUP)
        return "group";
    if (kind == GV3_SCENE_KIND_SHAPE)
        return "shape";
    if (kind == GV3_SCENE_KIND_TEXTURE)
        return "texture";
    if (kind == GV3_SCENE_KIND_TRANSFORM)
        return "transform";
    return "none";
}

const char *gv3_scene_geom_name(u32 geom)
{
    if (geom == GV3_SCENE_GEOM_POINT)
        return "point";
    if (geom == GV3_SCENE_GEOM_RECT)
        return "rect";
    if (geom == GV3_SCENE_GEOM_SQUARE)
        return "square";
    if (geom == GV3_SCENE_GEOM_CIRCLE)
        return "circle";
    if (geom == GV3_SCENE_GEOM_TRIANGLE)
        return "triangle";
    if (geom == GV3_SCENE_GEOM_ELLIPSE)
        return "ellipse";
    if (geom == GV3_SCENE_GEOM_LINE)
        return "line";
    return "none";
}

const char *gv3_scene_tex_name(u32 op)
{
    if (op == GV3_SCENE_TEX_SOLID)
        return "solid";
    if (op == GV3_SCENE_TEX_CHECKER)
        return "checker";
    if (op == GV3_SCENE_TEX_STRIPES)
        return "stripes";
    if (op == GV3_SCENE_TEX_GRADIENT)
        return "gradient";
    if (op == GV3_SCENE_TEX_NOISE)
        return "noise";
    return "none";
}

int gv3_scene_clear(Gv3Scene *out)
{
    if (!out)
        return GV3_SCENE_INVALID;
    scn_zero(out, sizeof(*out));
    out->root = GV3_SCENE_NONE;
    return GV3_SCENE_OK;
}

static int scn_init_node(Gv3SceneNode *n, u32 kind, const char *name, u32 parent)
{
    if (!n || !scn_kind_ok(kind) || !scn_name_ok(name))
        return GV3_SCENE_INVALID;
    scn_zero(n, sizeof(*n));
    n->used = 1;
    n->kind = kind;
    n->parent = parent;
    scn_copy(n->name, name, scn_len(name) + 1u);
    scn_xform_default(&n->xform);
    n->w = 1;
    n->h = 1;
    n->color = 0x00808080u;
    n->tex_w = 1;
    n->tex_h = 1;
    n->tex_cell = 1;
    n->tex_seed = 1;
    n->color0 = 0x00C8B496u;
    n->color1 = 0x00303030u;
    return GV3_SCENE_OK;
}

static int scn_rebuild_children(Gv3Scene *s)
{
    u32 i, p;
    if (!s)
        return GV3_SCENE_INVALID;
    for (i = 0; i < s->nnode; i++) {
        s->node[i].nchild = 0;
        scn_zero(s->node[i].child, sizeof(s->node[i].child));
    }
    for (i = 0; i < s->nnode; i++) {
        if (!s->node[i].used)
            return GV3_SCENE_INVALID;
        p = s->node[i].parent;
        if (p == GV3_SCENE_NONE)
            continue;
        if (p >= s->nnode || !s->node[p].used)
            return GV3_SCENE_INVALID;
        if (scn_leaf(s->node[p].kind))
            return GV3_SCENE_INVALID;
        if (!scn_container(s->node[p].kind))
            return GV3_SCENE_INVALID;
        if (s->node[p].nchild >= GV3_SCENE_MAX_CHILDREN)
            return GV3_SCENE_CAPACITY;
        s->node[p].child[s->node[p].nchild++] = i;
    }
    return GV3_SCENE_OK;
}

static int scn_find_root(const Gv3Scene *s, u32 *root)
{
    u32 i, nroot = 0, r = GV3_SCENE_NONE;
    if (!s || !root)
        return GV3_SCENE_INVALID;
    for (i = 0; i < s->nnode; i++) {
        if (!s->node[i].used)
            return GV3_SCENE_INVALID;
        if (s->node[i].parent == GV3_SCENE_NONE) {
            nroot++;
            r = i;
        }
    }
    if (nroot != 1u)
        return nroot == 0u ? GV3_SCENE_CYCLE : GV3_SCENE_INVALID;
    *root = r;
    return GV3_SCENE_OK;
}

static int scn_cycle_walk(const Gv3Scene *s, u32 id, u8 *color, u32 depth, u32 *maxd)
{
    u32 i, c, rc;
    if (!s || !color || !maxd)
        return GV3_SCENE_INVALID;
    if (id >= s->nnode || !s->node[id].used)
        return GV3_SCENE_INVALID;
    if (depth > GV3_SCENE_MAX_DEPTH)
        return GV3_SCENE_CAPACITY;
    if (color[id] == 1)
        return GV3_SCENE_CYCLE;
    if (color[id] == 2)
        return GV3_SCENE_CYCLE;
    color[id] = 1;
    if (depth > *maxd)
        *maxd = depth;
    for (i = 0; i < s->node[id].nchild; i++) {
        c = s->node[id].child[i];
        rc = (u32)scn_cycle_walk(s, c, color, depth + 1u, maxd);
        if ((int)rc != GV3_SCENE_OK)
            return (int)rc;
    }
    color[id] = 2;
    return GV3_SCENE_OK;
}

static int scn_node_fields_ok(const Gv3SceneNode *n)
{
    if (!n || !n->used || !scn_kind_ok(n->kind) || !scn_name_ok(n->name))
        return GV3_SCENE_INVALID;
    if (!scn_xform_ok(&n->xform))
        return GV3_SCENE_INVALID;
    if (n->nchild > GV3_SCENE_MAX_CHILDREN)
        return GV3_SCENE_CAPACITY;
    if (scn_leaf(n->kind) && n->nchild)
        return GV3_SCENE_INVALID;
    if (n->kind == GV3_SCENE_KIND_SHAPE) {
        if (!scn_geom_ok(n->geom))
            return GV3_SCENE_UNSUPPORTED;
        if (!scn_off_ok(n->x) || !scn_off_ok(n->y) || !scn_off_ok(n->w) || !scn_off_ok(n->h) ||
            !scn_off_ok(n->radius))
            return GV3_SCENE_INVALID;
        if (n->geom != GV3_SCENE_GEOM_POINT && n->geom != GV3_SCENE_GEOM_CIRCLE &&
            n->geom != GV3_SCENE_GEOM_LINE) {
            if (n->w <= 0 || n->h <= 0)
                return GV3_SCENE_INVALID;
        }
        if (n->geom == GV3_SCENE_GEOM_CIRCLE && n->radius <= 0)
            return GV3_SCENE_INVALID;
        if (n->geom == GV3_SCENE_GEOM_LINE && n->x == n->w && n->y == n->h)
            return GV3_SCENE_INVALID;
        if (n->w > (i64)GV3_SCENE_MAX_DIM || n->h > (i64)GV3_SCENE_MAX_DIM ||
            n->radius > (i64)GV3_SCENE_MAX_DIM)
            return GV3_SCENE_CAPACITY;
    }
    if (n->kind == GV3_SCENE_KIND_TEXTURE) {
        if (!scn_tex_ok(n->tex_op))
            return GV3_SCENE_UNSUPPORTED;
        if (!n->tex_w || !n->tex_h)
            return GV3_SCENE_INVALID;
        if (n->tex_w > GV3_SCENE_MAX_DIM || n->tex_h > GV3_SCENE_MAX_DIM)
            return GV3_SCENE_CAPACITY;
        if (n->tex_cell < 1u || n->tex_cell > 64u)
            return GV3_SCENE_INVALID;
    }
    if (n->kind != GV3_SCENE_KIND_SHAPE && n->geom != GV3_SCENE_GEOM_NONE)
        return GV3_SCENE_INVALID;
    if (n->kind != GV3_SCENE_KIND_TEXTURE && n->tex_op != GV3_SCENE_TEX_NONE)
        return GV3_SCENE_INVALID;
    return GV3_SCENE_OK;
}

int gv3_scene_validate(const Gv3Scene *s)
{
    u8 color[GV3_SCENE_MAX_NODES];
    u32 i, j, root, maxd = 0, seen = 0, expect_parent;
    int rc;
    if (!s)
        return GV3_SCENE_INVALID;
    if (!s->nnode)
        return GV3_SCENE_INVALID;
    if (s->nnode > GV3_SCENE_MAX_NODES)
        return GV3_SCENE_CAPACITY;
    scn_zero(color, sizeof(color));
    for (i = 0; i < s->nnode; i++) {
        rc = scn_node_fields_ok(&s->node[i]);
        if (rc != GV3_SCENE_OK)
            return rc;
        if (s->node[i].parent != GV3_SCENE_NONE) {
            if (s->node[i].parent >= s->nnode)
                return GV3_SCENE_INVALID;
            if (s->node[i].parent == i)
                return GV3_SCENE_CYCLE;
        }
        for (j = 0; j < s->node[i].nchild; j++) {
            if (s->node[i].child[j] >= s->nnode)
                return GV3_SCENE_INVALID;
            expect_parent = s->node[s->node[i].child[j]].parent;
            if (expect_parent != i)
                return GV3_SCENE_INVALID;
        }
    }
    rc = scn_find_root(s, &root);
    if (rc != GV3_SCENE_OK)
        return rc;
    if (s->root != root)
        return GV3_SCENE_INVALID;
    rc = scn_cycle_walk(s, root, color, 1u, &maxd);
    if (rc != GV3_SCENE_OK)
        return rc;
    for (i = 0; i < s->nnode; i++) {
        if (color[i] == 2)
            seen++;
        else
            return GV3_SCENE_CYCLE;
    }
    if (seen != s->nnode)
        return GV3_SCENE_CYCLE;
    if (maxd < 1u)
        return GV3_SCENE_INVALID;
    return GV3_SCENE_OK;
}

u64 gv3_scene_fingerprint(const Gv3Scene *s)
{
    u64 h = 14695981039346656037ull;
    u32 i, j;
    if (!s)
        return 0;
    h = scn_fnv_u32(h, s->nnode);
    h = scn_fnv_u32(h, s->root);
    for (i = 0; i < s->nnode && i < GV3_SCENE_MAX_NODES; i++) {
        const Gv3SceneNode *n = &s->node[i];
        h = scn_fnv_u32(h, n->used);
        h = scn_fnv_u32(h, n->kind);
        h = scn_fnv_u32(h, n->parent);
        h = scn_fnv_u32(h, n->nchild);
        for (j = 0; j < n->nchild && j < GV3_SCENE_MAX_CHILDREN; j++)
            h = scn_fnv_u32(h, n->child[j]);
        h = scn_fnv_str(h, n->name);
        h = scn_fnv_i64(h, n->xform.tx);
        h = scn_fnv_i64(h, n->xform.ty);
        h = scn_fnv_i64(h, n->xform.sx);
        h = scn_fnv_i64(h, n->xform.sy);
        h = scn_fnv_i64(h, n->xform.rot);
        h = scn_fnv_u32(h, n->geom);
        h = scn_fnv_i64(h, n->x);
        h = scn_fnv_i64(h, n->y);
        h = scn_fnv_i64(h, n->w);
        h = scn_fnv_i64(h, n->h);
        h = scn_fnv_i64(h, n->radius);
        h = scn_fnv_u32(h, n->color);
        h = scn_fnv_u32(h, n->tex_op);
        h = scn_fnv_u32(h, n->tex_w);
        h = scn_fnv_u32(h, n->tex_h);
        h = scn_fnv_u32(h, n->tex_cell);
        h = scn_fnv_u32(h, n->tex_seed);
        h = scn_fnv_u32(h, n->color0);
        h = scn_fnv_u32(h, n->color1);
    }
    return h;
}

int gv3_scene_add(Gv3Scene *s, u32 kind, const char *name, u32 parent, u32 *id_out)
{
    u32 id;
    int rc;
    if (!s || !id_out)
        return GV3_SCENE_INVALID;
    if (!scn_kind_ok(kind))
        return GV3_SCENE_UNSUPPORTED;
    if (!scn_name_ok(name))
        return scn_len(name) >= GV3_SCENE_MAX_NAME ? GV3_SCENE_CAPACITY : GV3_SCENE_INVALID;
    if (s->nnode >= GV3_SCENE_MAX_NODES)
        return GV3_SCENE_CAPACITY;
    if (parent == GV3_SCENE_NONE) {
        if (s->nnode)
            return GV3_SCENE_INVALID;
    } else {
        if (parent >= s->nnode || !s->node[parent].used)
            return GV3_SCENE_INVALID;
        if (!scn_container(s->node[parent].kind))
            return GV3_SCENE_INVALID;
        if (s->node[parent].nchild >= GV3_SCENE_MAX_CHILDREN)
            return GV3_SCENE_CAPACITY;
    }
    id = s->nnode;
    rc = scn_init_node(&s->node[id], kind, name, parent);
    if (rc != GV3_SCENE_OK)
        return rc;
    s->nnode++;
    if (parent == GV3_SCENE_NONE)
        s->root = id;
    rc = scn_rebuild_children(s);
    if (rc != GV3_SCENE_OK) {
        s->nnode--;
        scn_zero(&s->node[id], sizeof(s->node[id]));
        return rc;
    }
    *id_out = id;
    s->parsed = 1;
    s->fingerprint = gv3_scene_fingerprint(s);
    return GV3_SCENE_OK;
}

static int scn_id_ok(const Gv3Scene *s, u32 id)
{
    return s && id < s->nnode && s->node[id].used;
}

int gv3_scene_set_xform(Gv3Scene *s, u32 id, i64 tx, i64 ty, i64 sx, i64 sy, i64 rot)
{
    Gv3SceneXform x;
    if (!scn_id_ok(s, id))
        return GV3_SCENE_INVALID;
    x.tx = tx;
    x.ty = ty;
    x.sx = sx;
    x.sy = sy;
    x.rot = rot;
    if (!scn_xform_ok(&x))
        return GV3_SCENE_INVALID;
    s->node[id].xform = x;
    s->fingerprint = gv3_scene_fingerprint(s);
    return GV3_SCENE_OK;
}

int gv3_scene_set_shape(Gv3Scene *s, u32 id, u32 geom, i64 x, i64 y, i64 w, i64 h, i64 radius,
                        u32 color)
{
    if (!scn_id_ok(s, id) || s->node[id].kind != GV3_SCENE_KIND_SHAPE)
        return GV3_SCENE_INVALID;
    if (!scn_geom_ok(geom))
        return GV3_SCENE_UNSUPPORTED;
    s->node[id].geom = geom;
    s->node[id].x = x;
    s->node[id].y = y;
    s->node[id].w = w;
    s->node[id].h = h;
    s->node[id].radius = radius;
    s->node[id].color = color & 0x00FFFFFFu;
    if (scn_node_fields_ok(&s->node[id]) != GV3_SCENE_OK)
        return GV3_SCENE_INVALID;
    s->fingerprint = gv3_scene_fingerprint(s);
    return GV3_SCENE_OK;
}

int gv3_scene_set_texture(Gv3Scene *s, u32 id, u32 op, u32 w, u32 h, u32 cell, u32 seed, u32 c0,
                          u32 c1)
{
    if (!scn_id_ok(s, id) || s->node[id].kind != GV3_SCENE_KIND_TEXTURE)
        return GV3_SCENE_INVALID;
    if (!scn_tex_ok(op))
        return GV3_SCENE_UNSUPPORTED;
    s->node[id].tex_op = op;
    s->node[id].tex_w = w;
    s->node[id].tex_h = h;
    s->node[id].tex_cell = cell;
    s->node[id].tex_seed = seed;
    s->node[id].color0 = c0 & 0x00FFFFFFu;
    s->node[id].color1 = c1 & 0x00FFFFFFu;
    {
        int rc = scn_node_fields_ok(&s->node[id]);
        if (rc != GV3_SCENE_OK)
            return rc;
    }
    s->fingerprint = gv3_scene_fingerprint(s);
    return GV3_SCENE_OK;
}

static int scn_is_ancestor(const Gv3Scene *s, u32 anc, u32 id)
{
    u32 guard = 0, p;
    if (!s)
        return 0;
    p = id;
    while (p != GV3_SCENE_NONE && guard++ < GV3_SCENE_MAX_NODES) {
        if (p == anc)
            return 1;
        if (p >= s->nnode)
            return 0;
        p = s->node[p].parent;
    }
    return 0;
}

int gv3_scene_reparent(Gv3Scene *s, u32 id, u32 parent)
{
    u32 old;
    int rc;
    if (!scn_id_ok(s, id))
        return GV3_SCENE_INVALID;
    old = s->node[id].parent;
    if (parent == id)
        return GV3_SCENE_CYCLE;
    if (parent == GV3_SCENE_NONE) {
        if (s->root != id && s->root != GV3_SCENE_NONE)
            return GV3_SCENE_INVALID;
    } else {
        if (!scn_id_ok(s, parent))
            return GV3_SCENE_INVALID;
        if (!scn_container(s->node[parent].kind))
            return GV3_SCENE_INVALID;
        if (scn_is_ancestor(s, id, parent))
            return GV3_SCENE_CYCLE;
        if (s->node[id].parent != parent && s->node[parent].nchild >= GV3_SCENE_MAX_CHILDREN)
            return GV3_SCENE_CAPACITY;
    }
    s->node[id].parent = parent;
    if (parent == GV3_SCENE_NONE)
        s->root = id;
    else if (s->root == id)
        s->root = GV3_SCENE_NONE;
    rc = scn_rebuild_children(s);
    if (rc != GV3_SCENE_OK) {
        s->node[id].parent = old;
        scn_rebuild_children(s);
        return rc;
    }
    rc = gv3_scene_validate(s);
    if (rc != GV3_SCENE_OK) {
        s->node[id].parent = old;
        scn_rebuild_children(s);
        s->root = (old == GV3_SCENE_NONE) ? id : s->root;
        return rc;
    }
    s->fingerprint = gv3_scene_fingerprint(s);
    return GV3_SCENE_OK;
}

static int scn_put(char *out, u32 cap, u32 *n, const char *s)
{
    u32 i, ln;
    if (!out || !n || !s)
        return 0;
    ln = scn_len(s);
    if (*n + ln + 1u > cap)
        return 0;
    for (i = 0; i < ln; i++)
        out[*n + i] = s[i];
    *n += ln;
    out[*n] = 0;
    return 1;
}

static int scn_put_u32(char *out, u32 cap, u32 *n, u32 v)
{
    char t[16];
    int i = 15;
    t[15] = 0;
    if (!v) {
        t[--i] = '0';
    } else {
        while (v) {
            t[--i] = (char)('0' + (v % 10u));
            v /= 10u;
        }
    }
    return scn_put(out, cap, n, t + i);
}

static int scn_put_i64(char *out, u32 cap, u32 *n, i64 v)
{
    if (v < 0) {
        if (!scn_put(out, cap, n, "-"))
            return 0;
        if (v == (-9223372036854775807LL - 1))
            return scn_put(out, cap, n, "9223372036854775808");
        v = -v;
    }
    {
        char t[24];
        int i = 23;
        u64 u = (u64)v;
        t[23] = 0;
        if (!u) {
            t[--i] = '0';
        } else {
            while (u) {
                t[--i] = (char)('0' + (u % 10ull));
                u /= 10ull;
            }
        }
        return scn_put(out, cap, n, t + i);
    }
}

static int scn_walk_node(const Gv3Scene *s, u32 id, u32 depth, const Gv3SceneXform *world,
                         Gv3SceneWalk *walk)
{
    const Gv3SceneNode *n;
    Gv3SceneXform next;
    u32 i;
    char *rep;
    u32 cap;
    if (!s || !walk || id >= s->nnode)
        return GV3_SCENE_INVALID;
    n = &s->node[id];
    if (depth > GV3_SCENE_MAX_DEPTH)
        return GV3_SCENE_CAPACITY;
    walk->visits++;
    if (n->kind == GV3_SCENE_KIND_GROUP)
        walk->groups++;
    else if (n->kind == GV3_SCENE_KIND_SHAPE)
        walk->shapes++;
    else if (n->kind == GV3_SCENE_KIND_TEXTURE)
        walk->textures++;
    else if (n->kind == GV3_SCENE_KIND_TRANSFORM)
        walk->transforms++;
    if (depth > walk->max_depth)
        walk->max_depth = depth;
    next.tx = world->tx + n->xform.tx;
    next.ty = world->ty + n->xform.ty;
    next.sx = (world->sx * n->xform.sx) / (i64)GV3_SCENE_SCALE_ONE;
    next.sy = (world->sy * n->xform.sy) / (i64)GV3_SCENE_SCALE_ONE;
    next.rot = world->rot + n->xform.rot;
    if (!scn_off_ok(next.tx) || !scn_off_ok(next.ty))
        return GV3_SCENE_INVALID;
    rep = walk->report;
    cap = GV3_SCENE_MAX_WALK;
    if (!scn_put(rep, cap, &walk->nreport, "NODE "))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(rep, cap, &walk->nreport, id))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " kind="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, gv3_scene_kind_name(n->kind)))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " name="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, n->name))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " depth="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(rep, cap, &walk->nreport, depth))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " parent="))
        return GV3_SCENE_CAPACITY;
    if (n->parent == GV3_SCENE_NONE) {
        if (!scn_put(rep, cap, &walk->nreport, "none"))
            return GV3_SCENE_CAPACITY;
    } else if (!scn_put_u32(rep, cap, &walk->nreport, n->parent)) {
        return GV3_SCENE_CAPACITY;
    }
    if (!scn_put(rep, cap, &walk->nreport, " tx="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_i64(rep, cap, &walk->nreport, n->xform.tx))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " ty="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_i64(rep, cap, &walk->nreport, n->xform.ty))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " sx="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_i64(rep, cap, &walk->nreport, n->xform.sx))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " sy="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_i64(rep, cap, &walk->nreport, n->xform.sy))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " rot="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_i64(rep, cap, &walk->nreport, n->xform.rot))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " wtx="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_i64(rep, cap, &walk->nreport, next.tx))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(rep, cap, &walk->nreport, " wty="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_i64(rep, cap, &walk->nreport, next.ty))
        return GV3_SCENE_CAPACITY;
    if (n->kind == GV3_SCENE_KIND_SHAPE) {
        if (!scn_put(rep, cap, &walk->nreport, " geom="))
            return GV3_SCENE_CAPACITY;
        if (!scn_put(rep, cap, &walk->nreport, gv3_scene_geom_name(n->geom)))
            return GV3_SCENE_CAPACITY;
    }
    if (n->kind == GV3_SCENE_KIND_TEXTURE) {
        if (!scn_put(rep, cap, &walk->nreport, " op="))
            return GV3_SCENE_CAPACITY;
        if (!scn_put(rep, cap, &walk->nreport, gv3_scene_tex_name(n->tex_op)))
            return GV3_SCENE_CAPACITY;
    }
    if (!scn_put(rep, cap, &walk->nreport, "\n"))
        return GV3_SCENE_CAPACITY;
    for (i = 0; i < n->nchild; i++) {
        int rc = scn_walk_node(s, n->child[i], depth + 1u, &next, walk);
        if (rc != GV3_SCENE_OK)
            return rc;
    }
    return GV3_SCENE_OK;
}

int gv3_scene_traverse(const Gv3Scene *s, Gv3SceneWalk *walk)
{
    Gv3SceneXform ident;
    int rc;
    char head[160];
    u32 hn = 0;
    if (!walk)
        return GV3_SCENE_INVALID;
    scn_zero(walk, sizeof(*walk));
    rc = gv3_scene_validate(s);
    if (rc != GV3_SCENE_OK)
        return rc;
    scn_xform_default(&ident);
    rc = scn_walk_node(s, s->root, 1u, &ident, walk);
    if (rc != GV3_SCENE_OK) {
        scn_zero(walk, sizeof(*walk));
        return rc;
    }
    /* Prefix summary counts after the walk so callers can inspect both. */
    if (!scn_put(head, sizeof(head), &hn, "WALK n="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(head, sizeof(head), &hn, walk->visits))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(head, sizeof(head), &hn, " groups="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(head, sizeof(head), &hn, walk->groups))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(head, sizeof(head), &hn, " shapes="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(head, sizeof(head), &hn, walk->shapes))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(head, sizeof(head), &hn, " textures="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(head, sizeof(head), &hn, walk->textures))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(head, sizeof(head), &hn, " transforms="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(head, sizeof(head), &hn, walk->transforms))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(head, sizeof(head), &hn, " depth="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(head, sizeof(head), &hn, walk->max_depth))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(head, sizeof(head), &hn, "\n"))
        return GV3_SCENE_CAPACITY;
    if (hn + walk->nreport + 1u > GV3_SCENE_MAX_WALK) {
        scn_zero(walk, sizeof(*walk));
        return GV3_SCENE_CAPACITY;
    }
    {
        u32 i;
        for (i = walk->nreport; i > 0u; i--)
            walk->report[i + hn - 1u] = walk->report[i - 1u];
        for (i = 0; i < hn; i++)
            walk->report[i] = head[i];
        walk->nreport += hn;
        walk->report[walk->nreport] = 0;
    }
    return GV3_SCENE_OK;
}

int gv3_scene_equal(const Gv3Scene *a, const Gv3Scene *b)
{
    u32 i, j;
    if (!a || !b)
        return 0;
    if (a->nnode != b->nnode || a->root != b->root)
        return 0;
    for (i = 0; i < a->nnode; i++) {
        const Gv3SceneNode *x = &a->node[i];
        const Gv3SceneNode *y = &b->node[i];
        if (x->used != y->used || x->kind != y->kind || x->parent != y->parent ||
            x->nchild != y->nchild)
            return 0;
        if (!scn_eq(x->name, y->name))
            return 0;
        for (j = 0; j < x->nchild; j++) {
            if (x->child[j] != y->child[j])
                return 0;
        }
        if (x->xform.tx != y->xform.tx || x->xform.ty != y->xform.ty || x->xform.sx != y->xform.sx ||
            x->xform.sy != y->xform.sy || x->xform.rot != y->xform.rot)
            return 0;
        if (x->geom != y->geom || x->x != y->x || x->y != y->y || x->w != y->w || x->h != y->h ||
            x->radius != y->radius || x->color != y->color)
            return 0;
        if (x->tex_op != y->tex_op || x->tex_w != y->tex_w || x->tex_h != y->tex_h ||
            x->tex_cell != y->tex_cell || x->tex_seed != y->tex_seed || x->color0 != y->color0 ||
            x->color1 != y->color1)
            return 0;
    }
    return 1;
}

int gv3_scene_format(const Gv3Scene *s, char *out, u32 cap)
{
    u32 n = 0, i;
    int rc;
    if (!out || !cap)
        return GV3_SCENE_INVALID;
    out[0] = 0;
    rc = gv3_scene_validate(s);
    if (rc != GV3_SCENE_OK)
        return rc;
    if (!scn_put(out, cap, &n, "gv3.scene n="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(out, cap, &n, s->nnode))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(out, cap, &n, " root="))
        return GV3_SCENE_CAPACITY;
    if (!scn_put_u32(out, cap, &n, s->root))
        return GV3_SCENE_CAPACITY;
    if (!scn_put(out, cap, &n, " fp="))
        return GV3_SCENE_CAPACITY;
    {
        char t[24];
        int k = 23;
        u64 v = s->fingerprint ? s->fingerprint : gv3_scene_fingerprint(s);
        t[23] = 0;
        if (!v) {
            t[--k] = '0';
        } else {
            while (v) {
                t[--k] = (char)('0' + (v % 10ull));
                v /= 10ull;
            }
        }
        if (!scn_put(out, cap, &n, t + k))
            return GV3_SCENE_CAPACITY;
    }
    for (i = 0; i < s->nnode; i++) {
        const Gv3SceneNode *nd = &s->node[i];
        if (!scn_put(out, cap, &n, " | "))
            return GV3_SCENE_CAPACITY;
        if (!scn_put(out, cap, &n, nd->name))
            return GV3_SCENE_CAPACITY;
        if (!scn_put(out, cap, &n, ":"))
            return GV3_SCENE_CAPACITY;
        if (!scn_put(out, cap, &n, gv3_scene_kind_name(nd->kind)))
            return GV3_SCENE_CAPACITY;
    }
    return GV3_SCENE_OK;
}

static int scn_apply_attr(Gv3SceneNode *n, const char *key, const char *val)
{
    i64 iv;
    u32 uv;
    if (!n || !key || !val)
        return GV3_SCENE_INVALID;
    if (scn_ieq(key, "tx")) {
        if (!scn_parse_i64(val, &iv) || !scn_off_ok(iv))
            return GV3_SCENE_INVALID;
        n->xform.tx = iv;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "ty")) {
        if (!scn_parse_i64(val, &iv) || !scn_off_ok(iv))
            return GV3_SCENE_INVALID;
        n->xform.ty = iv;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "sx")) {
        if (!scn_parse_i64(val, &iv))
            return GV3_SCENE_INVALID;
        n->xform.sx = iv;
        return scn_xform_ok(&n->xform) ? GV3_SCENE_OK : GV3_SCENE_INVALID;
    }
    if (scn_ieq(key, "sy")) {
        if (!scn_parse_i64(val, &iv))
            return GV3_SCENE_INVALID;
        n->xform.sy = iv;
        return scn_xform_ok(&n->xform) ? GV3_SCENE_OK : GV3_SCENE_INVALID;
    }
    if (scn_ieq(key, "rot")) {
        if (!scn_parse_i64(val, &iv))
            return GV3_SCENE_INVALID;
        n->xform.rot = iv;
        return scn_xform_ok(&n->xform) ? GV3_SCENE_OK : GV3_SCENE_INVALID;
    }
    if (scn_ieq(key, "geom")) {
        if (n->kind != GV3_SCENE_KIND_SHAPE)
            return GV3_SCENE_INVALID;
        if (scn_parse_u32(val, &uv)) {
            if (!scn_geom_ok(uv))
                return GV3_SCENE_UNSUPPORTED;
            n->geom = uv;
            return GV3_SCENE_OK;
        }
        if (!scn_geom_from(val, &n->geom))
            return GV3_SCENE_UNSUPPORTED;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "op")) {
        if (n->kind != GV3_SCENE_KIND_TEXTURE)
            return GV3_SCENE_INVALID;
        if (scn_parse_u32(val, &uv)) {
            if (!scn_tex_ok(uv))
                return GV3_SCENE_UNSUPPORTED;
            n->tex_op = uv;
            return GV3_SCENE_OK;
        }
        if (!scn_tex_from(val, &n->tex_op))
            return GV3_SCENE_UNSUPPORTED;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "x")) {
        if (n->kind != GV3_SCENE_KIND_SHAPE || !scn_parse_i64(val, &n->x))
            return GV3_SCENE_INVALID;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "y")) {
        if (n->kind != GV3_SCENE_KIND_SHAPE || !scn_parse_i64(val, &n->y))
            return GV3_SCENE_INVALID;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "w")) {
        if (n->kind == GV3_SCENE_KIND_SHAPE) {
            if (!scn_parse_i64(val, &n->w))
                return GV3_SCENE_INVALID;
            return GV3_SCENE_OK;
        }
        if (n->kind == GV3_SCENE_KIND_TEXTURE) {
            if (!scn_parse_u32(val, &n->tex_w))
                return GV3_SCENE_INVALID;
            return GV3_SCENE_OK;
        }
        return GV3_SCENE_INVALID;
    }
    if (scn_ieq(key, "h")) {
        if (n->kind == GV3_SCENE_KIND_SHAPE) {
            if (!scn_parse_i64(val, &n->h))
                return GV3_SCENE_INVALID;
            return GV3_SCENE_OK;
        }
        if (n->kind == GV3_SCENE_KIND_TEXTURE) {
            if (!scn_parse_u32(val, &n->tex_h))
                return GV3_SCENE_INVALID;
            return GV3_SCENE_OK;
        }
        return GV3_SCENE_INVALID;
    }
    if (scn_ieq(key, "radius") || scn_ieq(key, "r")) {
        if (n->kind != GV3_SCENE_KIND_SHAPE || !scn_parse_i64(val, &n->radius))
            return GV3_SCENE_INVALID;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "color")) {
        if (n->kind != GV3_SCENE_KIND_SHAPE || !scn_parse_color(val, &n->color))
            return GV3_SCENE_INVALID;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "cell")) {
        if (n->kind != GV3_SCENE_KIND_TEXTURE || !scn_parse_u32(val, &n->tex_cell))
            return GV3_SCENE_INVALID;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "seed")) {
        if (n->kind != GV3_SCENE_KIND_TEXTURE || !scn_parse_u32(val, &n->tex_seed))
            return GV3_SCENE_INVALID;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "c0")) {
        if (n->kind != GV3_SCENE_KIND_TEXTURE || !scn_parse_color(val, &n->color0))
            return GV3_SCENE_INVALID;
        return GV3_SCENE_OK;
    }
    if (scn_ieq(key, "c1")) {
        if (n->kind != GV3_SCENE_KIND_TEXTURE || !scn_parse_color(val, &n->color1))
            return GV3_SCENE_INVALID;
        return GV3_SCENE_OK;
    }
    return GV3_SCENE_UNSUPPORTED;
}

static int scn_attr_boundary(ScnCur *c)
{
    ScnCur p;
    char key[24];
    int ch;
    if (!c)
        return 1;
    ch = scn_peek(c);
    if (!ch || ch == '{' || ch == '}')
        return 1;
    p = *c;
    if (scn_read_ident(&p, key, sizeof(key)) > 0) {
        if (scn_ieq(key, "node") || scn_ieq(key, "nnode") || scn_ieq(key, "root") ||
            scn_ieq(key, "scene") || scn_ieq(key, "group") || scn_ieq(key, "shape") ||
            scn_ieq(key, "texture") || scn_ieq(key, "transform") || scn_ieq(key, "xform"))
            return 1;
    }
    return 0;
}

static int scn_read_attrs(ScnCur *c, Gv3SceneNode *n)
{
    char key[24];
    char val[48];
    int rc;
    for (;;) {
        if (scn_attr_boundary(c))
            return GV3_SCENE_OK;
        rc = scn_read_ident(c, key, sizeof(key));
        if (rc < 0)
            return GV3_SCENE_CAPACITY;
        if (rc == 0)
            return GV3_SCENE_INVALID;
        if (!scn_eat(c, '='))
            return GV3_SCENE_INVALID;
        rc = scn_read_raw(c, val, sizeof(val));
        if (rc < 0)
            return GV3_SCENE_CAPACITY;
        if (rc == 0)
            return GV3_SCENE_INVALID;
        rc = scn_apply_attr(n, key, val);
        if (rc != GV3_SCENE_OK)
            return rc;
    }
}

static int scn_parse_node(ScnCur *c, Gv3Scene *s, u32 parent, u32 depth);

static int scn_parse_children(ScnCur *c, Gv3Scene *s, u32 parent, u32 depth)
{
    int rc;
    if (!scn_eat(c, '{'))
        return GV3_SCENE_INVALID;
    for (;;) {
        int ch = scn_peek(c);
        if (ch == '}') {
            c->i++;
            return GV3_SCENE_OK;
        }
        if (!ch)
            return GV3_SCENE_INVALID;
        rc = scn_parse_node(c, s, parent, depth + 1u);
        if (rc != GV3_SCENE_OK)
            return rc;
    }
}

static int scn_parse_node(ScnCur *c, Gv3Scene *s, u32 parent, u32 depth)
{
    char kindw[24];
    char name[GV3_SCENE_MAX_NAME];
    u32 kind = 0, id = 0;
    int rc;
    if (depth > GV3_SCENE_MAX_DEPTH)
        return GV3_SCENE_CAPACITY;
    rc = scn_read_ident(c, kindw, sizeof(kindw));
    if (rc < 0)
        return GV3_SCENE_CAPACITY;
    if (rc == 0)
        return GV3_SCENE_INVALID;
    if (!scn_kind_from(kindw, &kind))
        return GV3_SCENE_UNSUPPORTED;
    rc = scn_read_ident(c, name, sizeof(name));
    if (rc < 0)
        return GV3_SCENE_CAPACITY;
    if (rc == 0)
        return GV3_SCENE_INVALID;
    rc = gv3_scene_add(s, kind, name, parent, &id);
    if (rc != GV3_SCENE_OK)
        return rc;
    rc = scn_read_attrs(c, &s->node[id]);
    if (rc != GV3_SCENE_OK)
        return rc;
    if (scn_peek(c) == '{') {
        if (scn_leaf(kind))
            return GV3_SCENE_INVALID;
        rc = scn_parse_children(c, s, id, depth);
        if (rc != GV3_SCENE_OK)
            return rc;
    } else if (scn_container(kind)) {
        return GV3_SCENE_INVALID;
    }
    rc = scn_node_fields_ok(&s->node[id]);
    if (rc != GV3_SCENE_OK)
        return rc;
    return GV3_SCENE_OK;
}

static int scn_parse_nested(ScnCur *c, Gv3Scene *s)
{
    char kw[24];
    char name[GV3_SCENE_MAX_NAME];
    u32 id = 0;
    int rc;
    rc = scn_read_ident(c, kw, sizeof(kw));
    if (rc <= 0 || !scn_ieq(kw, "scene"))
        return GV3_SCENE_INVALID;
    rc = scn_read_ident(c, name, sizeof(name));
    if (rc < 0)
        return GV3_SCENE_CAPACITY;
    if (rc == 0)
        return GV3_SCENE_INVALID;
    rc = gv3_scene_add(s, GV3_SCENE_KIND_GROUP, name, GV3_SCENE_NONE, &id);
    if (rc != GV3_SCENE_OK)
        return rc;
    rc = scn_read_attrs(c, &s->node[id]);
    if (rc != GV3_SCENE_OK)
        return rc;
    rc = scn_parse_children(c, s, id, 1u);
    if (rc != GV3_SCENE_OK)
        return rc;
    if (scn_peek(c) != 0)
        return GV3_SCENE_INVALID;
    return GV3_SCENE_OK;
}

static int scn_parse_parent_tok(const char *s, u32 *out)
{
    if (!s || !out)
        return 0;
    if (scn_ieq(s, "none") || scn_ieq(s, "root") || scn_eq(s, "-")) {
        *out = GV3_SCENE_NONE;
        return 1;
    }
    return scn_parse_u32(s, out);
}

static int scn_parse_table(ScnCur *c, Gv3Scene *s)
{
    char tok[24];
    char kindw[24];
    char name[GV3_SCENE_MAX_NAME];
    char parentw[24];
    u32 expect = 0;
    int rc;
    rc = scn_read_ident(c, tok, sizeof(tok));
    if (rc <= 0)
        return GV3_SCENE_INVALID;
    if (scn_ieq(tok, "gv3")) {
        if (!scn_eat(c, '.'))
            return GV3_SCENE_INVALID;
        rc = scn_read_ident(c, tok, sizeof(tok));
        if (rc <= 0 || !scn_ieq(tok, "scene"))
            return GV3_SCENE_INVALID;
    } else if (!scn_ieq(tok, "scene") && !scn_ieq(tok, "nodes") && !scn_ieq(tok, "node")) {
        return GV3_SCENE_INVALID;
    }
    if (scn_ieq(tok, "node")) {
        /* First token already a node record: rewind by reparsing from start. */
        c->i = 0;
    }
    for (;;) {
        u32 kind = 0, id = 0, parent = 0, nid = 0;
        int ch = scn_peek(c);
        if (!ch)
            break;
        rc = scn_read_ident(c, tok, sizeof(tok));
        if (rc < 0)
            return GV3_SCENE_CAPACITY;
        if (rc == 0)
            return GV3_SCENE_INVALID;
        if (scn_ieq(tok, "nnode") || scn_ieq(tok, "root")) {
            char val[24];
            if (!scn_eat(c, '='))
                return GV3_SCENE_INVALID;
            rc = scn_read_raw(c, val, sizeof(val));
            if (rc <= 0)
                return GV3_SCENE_INVALID;
            continue;
        }
        if (!scn_ieq(tok, "node"))
            return GV3_SCENE_INVALID;
        rc = scn_read_raw(c, tok, sizeof(tok));
        if (rc <= 0 || !scn_parse_u32(tok, &nid))
            return GV3_SCENE_INVALID;
        if (nid != expect)
            return GV3_SCENE_INVALID;
        rc = scn_read_ident(c, kindw, sizeof(kindw));
        if (rc < 0)
            return GV3_SCENE_CAPACITY;
        if (rc == 0 || !scn_kind_from(kindw, &kind))
            return rc == 0 ? GV3_SCENE_INVALID : GV3_SCENE_UNSUPPORTED;
        rc = scn_read_ident(c, name, sizeof(name));
        if (rc < 0)
            return GV3_SCENE_CAPACITY;
        if (rc == 0)
            return GV3_SCENE_INVALID;
        rc = scn_read_raw(c, parentw, sizeof(parentw));
        if (rc <= 0 || !scn_parse_parent_tok(parentw, &parent))
            return GV3_SCENE_INVALID;
        if (s->nnode >= GV3_SCENE_MAX_NODES)
            return GV3_SCENE_CAPACITY;
        rc = scn_init_node(&s->node[s->nnode], kind, name, parent);
        if (rc != GV3_SCENE_OK)
            return rc;
        id = s->nnode;
        s->nnode++;
        rc = scn_read_attrs(c, &s->node[id]);
        if (rc != GV3_SCENE_OK)
            return rc;
        rc = scn_node_fields_ok(&s->node[id]);
        if (rc != GV3_SCENE_OK)
            return rc;
        expect++;
    }
    if (!s->nnode)
        return GV3_SCENE_INVALID;
    rc = scn_rebuild_children(s);
    if (rc != GV3_SCENE_OK)
        return rc;
    rc = scn_find_root(s, &s->root);
    if (rc != GV3_SCENE_OK)
        return rc;
    return GV3_SCENE_OK;
}

int gv3_scene_parse(const char *text, Gv3Scene *out)
{
    ScnCur c;
    char first[24];
    int rc;
    u32 n;
    if (!out)
        return GV3_SCENE_INVALID;
    gv3_scene_clear(out);
    if (!text)
        return GV3_SCENE_INVALID;
    n = scn_len(text);
    if (!n)
        return GV3_SCENE_INVALID;
    if (n > GV3_SCENE_MAX_TEXT)
        return GV3_SCENE_CAPACITY;
    c.s = text;
    c.i = 0;
    c.n = n;
    rc = scn_read_ident(&c, first, sizeof(first));
    if (rc < 0) {
        gv3_scene_clear(out);
        return GV3_SCENE_CAPACITY;
    }
    if (rc == 0) {
        gv3_scene_clear(out);
        return GV3_SCENE_INVALID;
    }
    c.i = 0;
    if (scn_ieq(first, "scene")) {
        /* Nested form requires braces after the root name. Table form uses node records. */
        ScnCur probe = c;
        char kw[24], nm[GV3_SCENE_MAX_NAME];
        scn_read_ident(&probe, kw, sizeof(kw));
        if (scn_read_ident(&probe, nm, sizeof(nm)) > 0 && scn_peek(&probe) == '{')
            rc = scn_parse_nested(&c, out);
        else
            rc = scn_parse_table(&c, out);
    } else if (scn_ieq(first, "gv3") || scn_ieq(first, "nodes") || scn_ieq(first, "node")) {
        rc = scn_parse_table(&c, out);
    } else {
        rc = GV3_SCENE_INVALID;
    }
    if (rc != GV3_SCENE_OK) {
        gv3_scene_clear(out);
        return rc;
    }
    rc = scn_rebuild_children(out);
    if (rc == GV3_SCENE_OK)
        rc = gv3_scene_validate(out);
    if (rc != GV3_SCENE_OK) {
        gv3_scene_clear(out);
        return rc;
    }
    out->parsed = 1;
    out->fingerprint = gv3_scene_fingerprint(out);
    return GV3_SCENE_OK;
}
