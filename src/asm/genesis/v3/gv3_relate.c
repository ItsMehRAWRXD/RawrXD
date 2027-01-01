/* Named 2D object relations. Kernel32 only, no CRT.
   Bounded named boxes, spatial predicates, fail-closed placement.
*/
#include "gv3_relate.h"

typedef struct {
    const char *s;
    u32 i;
    u32 n;
} RelCur;

static void rel_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void rel_copy(void *d, const void *s, u64 n)
{
    u8 *dd = (u8 *)d;
    const u8 *ss = (const u8 *)s;
    while (n--)
        *dd++ = *ss++;
}

static u32 rel_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int rel_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static char rel_low(int c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return (char)c;
}

static int rel_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && rel_low(*a) == rel_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int rel_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static int rel_ident0(int c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static int rel_ident(int c)
{
    return rel_ident0(c) || (c >= '0' && c <= '9') || c == '-';
}

static int rel_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int rel_name_ok(const char *name)
{
    u32 i, n;
    if (!name || !name[0])
        return 0;
    n = rel_len(name);
    if (n == 0 || n >= GV3_REL_MAX_NAME)
        return 0;
    if (!rel_ident0((unsigned char)name[0]))
        return 0;
    for (i = 1; i < n; i++) {
        int c = (unsigned char)name[i];
        if (!rel_ident0(c) && !rel_digit(c))
            return 0;
    }
    return 1;
}

static int rel_copy_name(char *dst, const char *src)
{
    u32 n;
    if (!rel_name_ok(src))
        return 0;
    n = rel_len(src);
    rel_copy(dst, src, n);
    dst[n] = 0;
    return 1;
}

static u64 rel_fnv_byte(u64 h, u8 b)
{
    h ^= (u64)b;
    h *= 1099511628211ull;
    return h;
}

static u64 rel_fnv_u32(u64 h, u32 v)
{
    h = rel_fnv_byte(h, (u8)(v & 255u));
    h = rel_fnv_byte(h, (u8)((v >> 8) & 255u));
    h = rel_fnv_byte(h, (u8)((v >> 16) & 255u));
    h = rel_fnv_byte(h, (u8)((v >> 24) & 255u));
    return h;
}

static u64 rel_fnv_i64(u64 h, i64 v)
{
    u64 u = (u64)v;
    u32 i;
    for (i = 0; i < 8u; i++)
        h = rel_fnv_byte(h, (u8)((u >> (8u * i)) & 255u));
    return h;
}

static u64 rel_fnv_str(u64 h, const char *s)
{
    if (!s)
        return rel_fnv_byte(h, 0);
    while (*s) {
        h = rel_fnv_byte(h, (u8)*s);
        s++;
    }
    return rel_fnv_byte(h, 0);
}

const char *gv3_relate_kind_name(u32 kind)
{
    if (kind == GV3_REL_LEFT_OF)
        return "left-of";
    if (kind == GV3_REL_RIGHT_OF)
        return "right-of";
    if (kind == GV3_REL_ABOVE)
        return "above";
    if (kind == GV3_REL_BELOW)
        return "below";
    if (kind == GV3_REL_INSIDE)
        return "inside";
    if (kind == GV3_REL_OVERLAPPING)
        return "overlapping";
    return "none";
}

int gv3_relate_kind_from_name(const char *name, u32 *kind_out)
{
    if (!name || !kind_out)
        return GV3_REL_INVALID;
    if (rel_ieq(name, "left-of") || rel_ieq(name, "left_of") || rel_ieq(name, "leftof")) {
        *kind_out = GV3_REL_LEFT_OF;
        return GV3_REL_OK;
    }
    if (rel_ieq(name, "right-of") || rel_ieq(name, "right_of") || rel_ieq(name, "rightof")) {
        *kind_out = GV3_REL_RIGHT_OF;
        return GV3_REL_OK;
    }
    if (rel_ieq(name, "above")) {
        *kind_out = GV3_REL_ABOVE;
        return GV3_REL_OK;
    }
    if (rel_ieq(name, "below")) {
        *kind_out = GV3_REL_BELOW;
        return GV3_REL_OK;
    }
    if (rel_ieq(name, "inside")) {
        *kind_out = GV3_REL_INSIDE;
        return GV3_REL_OK;
    }
    if (rel_ieq(name, "overlapping") || rel_ieq(name, "overlap")) {
        *kind_out = GV3_REL_OVERLAPPING;
        return GV3_REL_OK;
    }
    return GV3_REL_UNSUPPORTED;
}

static int canvas_ok(u32 w, u32 h)
{
    return w >= 1u && h >= 1u && w <= (u32)GV3_REL_MAX_CANVAS && h <= (u32)GV3_REL_MAX_CANVAS;
}

static int size_ok(u32 w, u32 h, u32 cw, u32 ch)
{
    return w >= 1u && h >= 1u && w <= cw && h <= ch;
}

static int box_fits(i64 x, i64 y, u32 w, u32 h, u32 cw, u32 ch)
{
    if (x < 0 || y < 0)
        return 0;
    if (x + (i64)w > (i64)cw)
        return 0;
    if (y + (i64)h > (i64)ch)
        return 0;
    return 1;
}

static int rel_left_of(i64 ax, i64 aw, i64 bx)
{
    return ax + aw <= bx;
}

static int rel_right_of(i64 ax, i64 bx, i64 bw)
{
    return bx + bw <= ax;
}

static int rel_above(i64 ay, i64 ah, i64 by)
{
    return ay + ah <= by;
}

static int rel_below(i64 ay, i64 by, i64 bh)
{
    return by + bh <= ay;
}

static int rel_inside(i64 ax, i64 ay, i64 aw, i64 ah, i64 bx, i64 by, i64 bw, i64 bh)
{
    return ax >= bx && ay >= by && ax + aw <= bx + bw && ay + ah <= by + bh;
}

static int rel_overlap(i64 ax, i64 ay, i64 aw, i64 ah, i64 bx, i64 by, i64 bw, i64 bh)
{
    return ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah;
}

static int pred_holds(const Gv3RelObject *a, const Gv3RelObject *b, u32 kind)
{
    i64 ax, ay, aw, ah, bx, by, bw, bh;
    if (!a || !b || !a->placed || !b->placed)
        return 0;
    ax = a->x;
    ay = a->y;
    aw = (i64)a->w;
    ah = (i64)a->h;
    bx = b->x;
    by = b->y;
    bw = (i64)b->w;
    bh = (i64)b->h;
    if (kind == GV3_REL_LEFT_OF)
        return rel_left_of(ax, aw, bx);
    if (kind == GV3_REL_RIGHT_OF)
        return rel_right_of(ax, bx, bw);
    if (kind == GV3_REL_ABOVE)
        return rel_above(ay, ah, by);
    if (kind == GV3_REL_BELOW)
        return rel_below(ay, by, bh);
    if (kind == GV3_REL_INSIDE)
        return rel_inside(ax, ay, aw, ah, bx, by, bw, bh);
    if (kind == GV3_REL_OVERLAPPING)
        return rel_overlap(ax, ay, aw, ah, bx, by, bw, bh);
    return 0;
}

static int find_name(const Gv3Relate *r, const char *name, u32 *id_out)
{
    u32 i;
    if (!r || !name)
        return GV3_REL_INVALID;
    for (i = 0; i < r->nobj; i++) {
        if (rel_eq(r->obj[i].name, name)) {
            if (id_out)
                *id_out = i;
            return GV3_REL_OK;
        }
    }
    return GV3_REL_UNKNOWN;
}

static int kind_ok(u32 kind)
{
    return kind >= GV3_REL_LEFT_OF && kind <= GV3_REL_OVERLAPPING;
}

int gv3_relate_clear(Gv3Relate *out)
{
    if (!out)
        return GV3_REL_INVALID;
    rel_zero(out, sizeof(*out));
    return GV3_REL_OK;
}

u64 gv3_relate_fingerprint(const Gv3Relate *r)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!r)
        return 0;
    h = rel_fnv_u32(h, r->canvas_w);
    h = rel_fnv_u32(h, r->canvas_h);
    h = rel_fnv_u32(h, r->nobj);
    h = rel_fnv_u32(h, r->nrel);
    for (i = 0; i < r->nobj; i++) {
        h = rel_fnv_str(h, r->obj[i].name);
        h = rel_fnv_u32(h, r->obj[i].w);
        h = rel_fnv_u32(h, r->obj[i].h);
        h = rel_fnv_i64(h, r->obj[i].x);
        h = rel_fnv_i64(h, r->obj[i].y);
        h = rel_fnv_u32(h, r->obj[i].placed);
        h = rel_fnv_u32(h, r->obj[i].fixed);
    }
    for (i = 0; i < r->nrel; i++) {
        h = rel_fnv_u32(h, r->rel[i].kind);
        h = rel_fnv_u32(h, r->rel[i].a);
        h = rel_fnv_u32(h, r->rel[i].b);
    }
    return h;
}

int gv3_relate_set_canvas(Gv3Relate *r, u32 w, u32 h)
{
    u32 i;
    if (!r)
        return GV3_REL_INVALID;
    if (!canvas_ok(w, h))
        return (w == 0 || h == 0) ? GV3_REL_INVALID : GV3_REL_CAPACITY;
    for (i = 0; i < r->nobj; i++) {
        if (!size_ok(r->obj[i].w, r->obj[i].h, w, h))
            return GV3_REL_INVALID;
        if (r->obj[i].placed && !box_fits(r->obj[i].x, r->obj[i].y, r->obj[i].w, r->obj[i].h, w, h))
            return GV3_REL_INVALID;
    }
    r->canvas_w = w;
    r->canvas_h = h;
    r->fingerprint = gv3_relate_fingerprint(r);
    return GV3_REL_OK;
}

int gv3_relate_find(const Gv3Relate *r, const char *name, u32 *id_out)
{
    if (!r || !id_out)
        return GV3_REL_INVALID;
    if (!rel_name_ok(name))
        return GV3_REL_INVALID;
    return find_name(r, name, id_out);
}

int gv3_relate_add_object(Gv3Relate *r, const char *name, u32 w, u32 h, u32 *id_out)
{
    u32 id;
    int rc;
    if (!r)
        return GV3_REL_INVALID;
    if (!canvas_ok(r->canvas_w, r->canvas_h))
        return GV3_REL_INVALID;
    if (!rel_name_ok(name))
        return GV3_REL_INVALID;
    if (!size_ok(w, h, r->canvas_w, r->canvas_h))
        return GV3_REL_INVALID;
    rc = find_name(r, name, &id);
    if (rc == GV3_REL_OK)
        return GV3_REL_INVALID;
    if (r->nobj >= (u32)GV3_REL_MAX_OBJ)
        return GV3_REL_CAPACITY;
    id = r->nobj;
    rel_zero(&r->obj[id], sizeof(r->obj[id]));
    if (!rel_copy_name(r->obj[id].name, name))
        return GV3_REL_INVALID;
    r->obj[id].w = w;
    r->obj[id].h = h;
    r->nobj++;
    r->fingerprint = gv3_relate_fingerprint(r);
    if (id_out)
        *id_out = id;
    return GV3_REL_OK;
}

int gv3_relate_fix(Gv3Relate *r, const char *name, i64 x, i64 y)
{
    u32 id;
    int rc;
    if (!r)
        return GV3_REL_INVALID;
    if (!rel_name_ok(name))
        return GV3_REL_INVALID;
    rc = find_name(r, name, &id);
    if (rc != GV3_REL_OK)
        return rc;
    if (!box_fits(x, y, r->obj[id].w, r->obj[id].h, r->canvas_w, r->canvas_h))
        return GV3_REL_INVALID;
    r->obj[id].x = x;
    r->obj[id].y = y;
    r->obj[id].placed = 1;
    r->obj[id].fixed = 1;
    r->fingerprint = gv3_relate_fingerprint(r);
    return GV3_REL_OK;
}

int gv3_relate_add(Gv3Relate *r, u32 kind, const char *a, const char *b)
{
    u32 ia, ib, i;
    int rc;
    if (!r)
        return GV3_REL_INVALID;
    if (!kind_ok(kind))
        return GV3_REL_UNSUPPORTED;
    if (!rel_name_ok(a) || !rel_name_ok(b))
        return GV3_REL_INVALID;
    rc = find_name(r, a, &ia);
    if (rc != GV3_REL_OK)
        return rc;
    rc = find_name(r, b, &ib);
    if (rc != GV3_REL_OK)
        return rc;
    if (ia == ib)
        return GV3_REL_CONTRADICTION;
    for (i = 0; i < r->nrel; i++) {
        if (r->rel[i].kind == kind && r->rel[i].a == ia && r->rel[i].b == ib)
            return GV3_REL_OK;
    }
    if (r->nrel >= (u32)GV3_REL_MAX_REL)
        return GV3_REL_CAPACITY;
    r->rel[r->nrel].kind = kind;
    r->rel[r->nrel].a = ia;
    r->rel[r->nrel].b = ib;
    r->nrel++;
    r->fingerprint = gv3_relate_fingerprint(r);
    return GV3_REL_OK;
}

int gv3_relate_box(const Gv3Relate *r, const char *name, i64 *x, i64 *y, u32 *w, u32 *h)
{
    u32 id;
    int rc;
    if (!r || !x || !y || !w || !h)
        return GV3_REL_INVALID;
    if (!rel_name_ok(name))
        return GV3_REL_INVALID;
    rc = find_name(r, name, &id);
    if (rc != GV3_REL_OK)
        return rc;
    if (!r->obj[id].placed)
        return GV3_REL_INVALID;
    *x = r->obj[id].x;
    *y = r->obj[id].y;
    *w = r->obj[id].w;
    *h = r->obj[id].h;
    return GV3_REL_OK;
}

int gv3_relate_holds(const Gv3Relate *r, u32 kind, const char *a, const char *b, u32 *hit)
{
    u32 ia, ib;
    int rc;
    if (!r || !hit)
        return GV3_REL_INVALID;
    if (!kind_ok(kind))
        return GV3_REL_UNSUPPORTED;
    if (!rel_name_ok(a) || !rel_name_ok(b))
        return GV3_REL_INVALID;
    rc = find_name(r, a, &ia);
    if (rc != GV3_REL_OK)
        return rc;
    rc = find_name(r, b, &ib);
    if (rc != GV3_REL_OK)
        return rc;
    if (!r->obj[ia].placed || !r->obj[ib].placed)
        return GV3_REL_INVALID;
    *hit = pred_holds(&r->obj[ia], &r->obj[ib], kind) ? 1u : 0u;
    return GV3_REL_OK;
}

static int close_logic(const Gv3Relate *r)
{
    u8 left[GV3_REL_MAX_OBJ][GV3_REL_MAX_OBJ];
    u8 above[GV3_REL_MAX_OBJ][GV3_REL_MAX_OBJ];
    u8 inside[GV3_REL_MAX_OBJ][GV3_REL_MAX_OBJ];
    u8 overlap[GV3_REL_MAX_OBJ][GV3_REL_MAX_OBJ];
    u8 disjoint[GV3_REL_MAX_OBJ][GV3_REL_MAX_OBJ];
    u32 n, i, j, k, pass, changed;
    if (!r)
        return GV3_REL_INVALID;
    n = r->nobj;
    if (n > (u32)GV3_REL_MAX_OBJ || r->nrel > (u32)GV3_REL_MAX_REL)
        return GV3_REL_CAPACITY;
    rel_zero(left, sizeof(left));
    rel_zero(above, sizeof(above));
    rel_zero(inside, sizeof(inside));
    rel_zero(overlap, sizeof(overlap));
    rel_zero(disjoint, sizeof(disjoint));
    for (i = 0; i < n; i++)
        inside[i][i] = 1;
    for (i = 0; i < r->nrel; i++) {
        u32 a = r->rel[i].a;
        u32 b = r->rel[i].b;
        u32 kind = r->rel[i].kind;
        if (a >= n || b >= n || a == b)
            return GV3_REL_CONTRADICTION;
        if (!kind_ok(kind))
            return GV3_REL_UNSUPPORTED;
        if (kind == GV3_REL_LEFT_OF) {
            left[a][b] = 1;
            disjoint[a][b] = 1;
            disjoint[b][a] = 1;
        } else if (kind == GV3_REL_RIGHT_OF) {
            left[b][a] = 1;
            disjoint[a][b] = 1;
            disjoint[b][a] = 1;
        } else if (kind == GV3_REL_ABOVE) {
            above[a][b] = 1;
            disjoint[a][b] = 1;
            disjoint[b][a] = 1;
        } else if (kind == GV3_REL_BELOW) {
            above[b][a] = 1;
            disjoint[a][b] = 1;
            disjoint[b][a] = 1;
        } else if (kind == GV3_REL_INSIDE) {
            inside[a][b] = 1;
            overlap[a][b] = 1;
            overlap[b][a] = 1;
        } else if (kind == GV3_REL_OVERLAPPING) {
            overlap[a][b] = 1;
            overlap[b][a] = 1;
        }
    }
    for (pass = 0; pass < 64u; pass++) {
        changed = 0;
        for (k = 0; k < n; k++) {
            for (i = 0; i < n; i++) {
                for (j = 0; j < n; j++) {
                    if (left[i][k] && left[k][j] && !left[i][j]) {
                        left[i][j] = 1;
                        changed = 1;
                    }
                    if (above[i][k] && above[k][j] && !above[i][j]) {
                        above[i][j] = 1;
                        changed = 1;
                    }
                    if (inside[i][k] && inside[k][j] && !inside[i][j]) {
                        inside[i][j] = 1;
                        changed = 1;
                    }
                }
            }
        }
        for (i = 0; i < n; i++) {
            for (j = 0; j < n; j++) {
                if (left[i][j] || above[i][j]) {
                    if (!disjoint[i][j] || !disjoint[j][i]) {
                        disjoint[i][j] = 1;
                        disjoint[j][i] = 1;
                        changed = 1;
                    }
                }
                if (inside[i][j] && i != j) {
                    if (!overlap[i][j] || !overlap[j][i]) {
                        overlap[i][j] = 1;
                        overlap[j][i] = 1;
                        changed = 1;
                    }
                }
            }
        }
        for (i = 0; i < n; i++) {
            for (j = 0; j < n; j++) {
                for (k = 0; k < n; k++) {
                    if (inside[i][j] && left[j][k] && !left[i][k]) {
                        left[i][k] = 1;
                        changed = 1;
                    }
                    if (inside[i][j] && left[k][j] && !left[k][i]) {
                        left[k][i] = 1;
                        changed = 1;
                    }
                    if (inside[i][j] && above[j][k] && !above[i][k]) {
                        above[i][k] = 1;
                        changed = 1;
                    }
                    if (inside[i][j] && above[k][j] && !above[k][i]) {
                        above[k][i] = 1;
                        changed = 1;
                    }
                    if (inside[i][k] && disjoint[j][k] && i != j && !disjoint[i][j]) {
                        disjoint[i][j] = 1;
                        disjoint[j][i] = 1;
                        changed = 1;
                    }
                }
            }
        }
        if (!changed)
            break;
    }
    if (pass == 64u && changed)
        return GV3_REL_CAPACITY;
    for (i = 0; i < n; i++) {
        if (left[i][i] || above[i][i])
            return GV3_REL_CONTRADICTION;
        for (j = 0; j < n; j++) {
            if (i == j)
                continue;
            if (left[i][j] && left[j][i])
                return GV3_REL_CONTRADICTION;
            if (above[i][j] && above[j][i])
                return GV3_REL_CONTRADICTION;
            if (overlap[i][j] && disjoint[i][j])
                return GV3_REL_CONTRADICTION;
            if (inside[i][j]) {
                if (r->obj[i].w > r->obj[j].w || r->obj[i].h > r->obj[j].h)
                    return GV3_REL_CONTRADICTION;
                if (left[i][j] || left[j][i] || above[i][j] || above[j][i])
                    return GV3_REL_CONTRADICTION;
            }
            if (inside[i][j] && inside[j][i]) {
                if (r->obj[i].w != r->obj[j].w || r->obj[i].h != r->obj[j].h)
                    return GV3_REL_CONTRADICTION;
            }
        }
    }
    return GV3_REL_OK;
}

int gv3_relate_check(const Gv3Relate *r)
{
    u32 i;
    if (!r)
        return GV3_REL_INVALID;
    if (!canvas_ok(r->canvas_w, r->canvas_h))
        return GV3_REL_INVALID;
    if (r->nobj == 0 || r->nobj > (u32)GV3_REL_MAX_OBJ)
        return r->nobj == 0 ? GV3_REL_INVALID : GV3_REL_CAPACITY;
    for (i = 0; i < r->nobj; i++) {
        if (!rel_name_ok(r->obj[i].name))
            return GV3_REL_INVALID;
        if (!size_ok(r->obj[i].w, r->obj[i].h, r->canvas_w, r->canvas_h))
            return GV3_REL_INVALID;
        if (r->obj[i].placed &&
            !box_fits(r->obj[i].x, r->obj[i].y, r->obj[i].w, r->obj[i].h, r->canvas_w, r->canvas_h))
            return GV3_REL_INVALID;
    }
    return close_logic(r);
}

static int geom_ok_world(const Gv3Relate *r)
{
    u32 i;
    for (i = 0; i < r->nobj; i++) {
        if (!r->obj[i].placed)
            return 0;
        if (!box_fits(r->obj[i].x, r->obj[i].y, r->obj[i].w, r->obj[i].h, r->canvas_w, r->canvas_h))
            return 0;
    }
    for (i = 0; i < r->nrel; i++) {
        const Gv3RelObject *a = &r->obj[r->rel[i].a];
        const Gv3RelObject *b = &r->obj[r->rel[i].b];
        if (!pred_holds(a, b, r->rel[i].kind))
            return 0;
    }
    return 1;
}

int gv3_relate_validate(const Gv3Relate *r)
{
    int rc = gv3_relate_check(r);
    if (rc != GV3_REL_OK)
        return rc;
    if (!geom_ok_world(r))
        return GV3_REL_CONTRADICTION;
    return GV3_REL_OK;
}

static int clamp_range(i64 *lo, i64 *hi, i64 nlo, i64 nhi)
{
    if (nlo > *lo)
        *lo = nlo;
    if (nhi < *hi)
        *hi = nhi;
    return *lo <= *hi;
}

static int domain_for(const Gv3Relate *r, u32 id, i64 *xmin, i64 *xmax, i64 *ymin, i64 *ymax)
{
    const Gv3RelObject *o = &r->obj[id];
    u32 i;
    i64 x0, x1, y0, y1;
    x0 = 0;
    y0 = 0;
    x1 = (i64)r->canvas_w - (i64)o->w;
    y1 = (i64)r->canvas_h - (i64)o->h;
    if (x1 < 0 || y1 < 0)
        return 0;
    for (i = 0; i < r->nrel; i++) {
        u32 a = r->rel[i].a;
        u32 b = r->rel[i].b;
        u32 kind = r->rel[i].kind;
        const Gv3RelObject *other;
        u32 oid;
        int self_is_a;
        if (a != id && b != id)
            continue;
        self_is_a = (a == id);
        oid = self_is_a ? b : a;
        other = &r->obj[oid];
        if (!other->placed)
            continue;
        if (kind == GV3_REL_LEFT_OF) {
            if (self_is_a) {
                if (!clamp_range(&x0, &x1, x0, other->x - (i64)o->w))
                    return 0;
            } else {
                if (!clamp_range(&x0, &x1, other->x + (i64)other->w, x1))
                    return 0;
            }
        } else if (kind == GV3_REL_RIGHT_OF) {
            if (self_is_a) {
                if (!clamp_range(&x0, &x1, other->x + (i64)other->w, x1))
                    return 0;
            } else {
                if (!clamp_range(&x0, &x1, x0, other->x - (i64)o->w))
                    return 0;
            }
        } else if (kind == GV3_REL_ABOVE) {
            if (self_is_a) {
                if (!clamp_range(&y0, &y1, y0, other->y - (i64)o->h))
                    return 0;
            } else {
                if (!clamp_range(&y0, &y1, other->y + (i64)other->h, y1))
                    return 0;
            }
        } else if (kind == GV3_REL_BELOW) {
            if (self_is_a) {
                if (!clamp_range(&y0, &y1, other->y + (i64)other->h, y1))
                    return 0;
            } else {
                if (!clamp_range(&y0, &y1, y0, other->y - (i64)o->h))
                    return 0;
            }
        } else if (kind == GV3_REL_INSIDE) {
            if (self_is_a) {
                if (!clamp_range(&x0, &x1, other->x, other->x + (i64)other->w - (i64)o->w))
                    return 0;
                if (!clamp_range(&y0, &y1, other->y, other->y + (i64)other->h - (i64)o->h))
                    return 0;
            } else {
                if (!clamp_range(&x0, &x1, other->x + (i64)other->w - (i64)o->w, other->x))
                    return 0;
                if (!clamp_range(&y0, &y1, other->y + (i64)other->h - (i64)o->h, other->y))
                    return 0;
            }
        } else if (kind == GV3_REL_OVERLAPPING) {
            if (!clamp_range(&x0, &x1, other->x - (i64)o->w + 1, other->x + (i64)other->w - 1))
                return 0;
            if (!clamp_range(&y0, &y1, other->y - (i64)o->h + 1, other->y + (i64)other->h - 1))
                return 0;
        }
    }
    *xmin = x0;
    *xmax = x1;
    *ymin = y0;
    *ymax = y1;
    return 1;
}

static int partial_ok(const Gv3Relate *r, u32 just)
{
    u32 i;
    if (!box_fits(r->obj[just].x, r->obj[just].y, r->obj[just].w, r->obj[just].h, r->canvas_w,
                  r->canvas_h))
        return 0;
    for (i = 0; i < r->nrel; i++) {
        u32 a = r->rel[i].a;
        u32 b = r->rel[i].b;
        if (a != just && b != just)
            continue;
        if (!r->obj[a].placed || !r->obj[b].placed)
            continue;
        if (!pred_holds(&r->obj[a], &r->obj[b], r->rel[i].kind))
            return 0;
    }
    return 1;
}

static int remaining_domains_ok(const Gv3Relate *r, const u32 *order, u32 norder, u32 k)
{
    u32 i;
    i64 xmin, xmax, ymin, ymax;
    for (i = k; i < norder; i++) {
        if (!domain_for(r, order[i], &xmin, &xmax, &ymin, &ymax))
            return 0;
    }
    return 1;
}

static int place_search(Gv3Relate *r, u32 *order, u32 norder, u32 k, u32 *steps)
{
    i64 xmin, xmax, ymin, ymax, x, y;
    u32 id;
    int rc;
    if (k >= norder)
        return geom_ok_world(r) ? GV3_REL_OK : GV3_REL_CONTRADICTION;
    id = order[k];
    if (!domain_for(r, id, &xmin, &xmax, &ymin, &ymax))
        return GV3_REL_CONTRADICTION;
    for (y = ymin; y <= ymax; y++) {
        for (x = xmin; x <= xmax; x++) {
            (*steps)++;
            if (*steps > (u32)GV3_REL_MAX_STEPS)
                return GV3_REL_CAPACITY;
            r->obj[id].x = x;
            r->obj[id].y = y;
            r->obj[id].placed = 1;
            if (partial_ok(r, id) && remaining_domains_ok(r, order, norder, k + 1u)) {
                rc = place_search(r, order, norder, k + 1u, steps);
                if (rc == GV3_REL_OK)
                    return GV3_REL_OK;
                if (rc == GV3_REL_CAPACITY)
                    return rc;
            }
            r->obj[id].placed = 0;
            r->obj[id].x = 0;
            r->obj[id].y = 0;
        }
    }
    return GV3_REL_CONTRADICTION;
}

int gv3_relate_place(Gv3Relate *r)
{
    u32 order[GV3_REL_MAX_OBJ];
    u32 norder = 0;
    u32 i, steps = 0;
    int rc;
    rc = gv3_relate_check(r);
    if (rc != GV3_REL_OK)
        return rc;
    for (i = 0; i < r->nobj; i++) {
        if (r->obj[i].fixed) {
            if (!r->obj[i].placed)
                return GV3_REL_INVALID;
        } else {
            r->obj[i].placed = 0;
            r->obj[i].x = 0;
            r->obj[i].y = 0;
            order[norder++] = i;
        }
    }
    if (norder == 0) {
        rc = gv3_relate_validate(r);
        r->fingerprint = gv3_relate_fingerprint(r);
        return rc;
    }
    rc = place_search(r, order, norder, 0, &steps);
    if (rc != GV3_REL_OK) {
        for (i = 0; i < r->nobj; i++) {
            if (!r->obj[i].fixed) {
                r->obj[i].placed = 0;
                r->obj[i].x = 0;
                r->obj[i].y = 0;
            }
        }
        r->fingerprint = gv3_relate_fingerprint(r);
        return rc;
    }
    r->fingerprint = gv3_relate_fingerprint(r);
    return GV3_REL_OK;
}

static void cur_init(RelCur *c, const char *s)
{
    c->s = s;
    c->i = 0;
    c->n = rel_len(s);
}

static void cur_skip(RelCur *c)
{
    while (c->i < c->n) {
        int ch = (unsigned char)c->s[c->i];
        if (rel_space(ch)) {
            c->i++;
            continue;
        }
        if (ch == '#') {
            while (c->i < c->n && c->s[c->i] != '\n')
                c->i++;
            continue;
        }
        break;
    }
}

static int cur_tok(RelCur *c, char *out, u32 cap)
{
    u32 n = 0;
    int ch;
    cur_skip(c);
    if (c->i >= c->n)
        return 0;
    ch = (unsigned char)c->s[c->i];
    if (ch == '-' || rel_digit(ch)) {
        if (ch == '-') {
            if (n + 1u >= cap)
                return -1;
            out[n++] = '-';
            c->i++;
            if (c->i >= c->n || !rel_digit((unsigned char)c->s[c->i]))
                return -1;
        }
        while (c->i < c->n && rel_digit((unsigned char)c->s[c->i])) {
            if (n + 1u >= cap)
                return -1;
            out[n++] = c->s[c->i++];
        }
        out[n] = 0;
        return 1;
    }
    if (!rel_ident0(ch) && ch != '-')
        return -1;
    while (c->i < c->n && rel_ident((unsigned char)c->s[c->i])) {
        if (n + 1u >= cap)
            return -1;
        out[n++] = c->s[c->i++];
    }
    if (n == 0)
        return -1;
    out[n] = 0;
    return 1;
}

static int parse_u32(const char *s, u32 *out)
{
    u64 v = 0;
    u32 i = 0;
    if (!s || !s[0] || s[0] == '-')
        return 0;
    while (s[i]) {
        if (!rel_digit((unsigned char)s[i]))
            return 0;
        v = v * 10ull + (u64)(s[i] - '0');
        if (v > 0xFFFFFFFFull)
            return 0;
        i++;
    }
    *out = (u32)v;
    return 1;
}

static int parse_i64(const char *s, i64 *out)
{
    u64 v = 0;
    u32 i = 0;
    int neg = 0;
    if (!s || !s[0])
        return 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1;
        if (!s[1])
            return 0;
    }
    while (s[i]) {
        if (!rel_digit((unsigned char)s[i]))
            return 0;
        if (v > 922337203685477580ull)
            return 0;
        v = v * 10ull + (u64)(s[i] - '0');
        i++;
    }
    if (neg) {
        if (v > 9223372036854775808ull)
            return 0;
        *out = (v == 9223372036854775808ull) ? (i64)(-9223372036854775807ll - 1) : -(i64)v;
    } else {
        if (v > 9223372036854775807ull)
            return 0;
        *out = (i64)v;
    }
    return 1;
}

int gv3_relate_parse(const char *text, Gv3Relate *out)
{
    RelCur cur;
    char tok[GV3_REL_MAX_NAME];
    char name[GV3_REL_MAX_NAME];
    char a[GV3_REL_MAX_NAME];
    char b[GV3_REL_MAX_NAME];
    u32 w, h, kind;
    i64 x, y;
    int t;
    int rc;
    int saw_canvas = 0;
    if (!out)
        return GV3_REL_INVALID;
    rc = gv3_relate_clear(out);
    if (rc != GV3_REL_OK)
        return rc;
    if (!text)
        return GV3_REL_INVALID;
    if (rel_len(text) == 0)
        return GV3_REL_INVALID;
    if (rel_len(text) > (u32)GV3_REL_MAX_TEXT)
        return GV3_REL_CAPACITY;
    cur_init(&cur, text);
    for (;;) {
        t = cur_tok(&cur, tok, GV3_REL_MAX_NAME);
        if (t == 0)
            break;
        if (t < 0)
            return GV3_REL_INVALID;
        if (rel_ieq(tok, "canvas")) {
            if (saw_canvas)
                return GV3_REL_INVALID;
            t = cur_tok(&cur, tok, GV3_REL_MAX_NAME);
            if (t != 1 || !parse_u32(tok, &w))
                return GV3_REL_INVALID;
            t = cur_tok(&cur, tok, GV3_REL_MAX_NAME);
            if (t != 1 || !parse_u32(tok, &h))
                return GV3_REL_INVALID;
            rc = gv3_relate_set_canvas(out, w, h);
            if (rc != GV3_REL_OK)
                return rc;
            saw_canvas = 1;
        } else if (rel_ieq(tok, "object")) {
            if (!saw_canvas)
                return GV3_REL_INVALID;
            t = cur_tok(&cur, name, GV3_REL_MAX_NAME);
            if (t != 1 || !rel_name_ok(name))
                return GV3_REL_INVALID;
            t = cur_tok(&cur, tok, GV3_REL_MAX_NAME);
            if (t != 1 || !parse_u32(tok, &w))
                return GV3_REL_INVALID;
            t = cur_tok(&cur, tok, GV3_REL_MAX_NAME);
            if (t != 1 || !parse_u32(tok, &h))
                return GV3_REL_INVALID;
            rc = gv3_relate_add_object(out, name, w, h, 0);
            if (rc != GV3_REL_OK)
                return rc;
            {
                u32 save = cur.i;
                t = cur_tok(&cur, tok, GV3_REL_MAX_NAME);
                if (t == 1 && rel_ieq(tok, "at")) {
                    t = cur_tok(&cur, tok, GV3_REL_MAX_NAME);
                    if (t != 1 || !parse_i64(tok, &x))
                        return GV3_REL_INVALID;
                    t = cur_tok(&cur, tok, GV3_REL_MAX_NAME);
                    if (t != 1 || !parse_i64(tok, &y))
                        return GV3_REL_INVALID;
                    rc = gv3_relate_fix(out, name, x, y);
                    if (rc != GV3_REL_OK)
                        return rc;
                } else if (t == 1) {
                    cur.i = save;
                } else if (t < 0) {
                    return GV3_REL_INVALID;
                } else {
                    break;
                }
            }
        } else if (rel_ieq(tok, "rel") || rel_ieq(tok, "relation")) {
            if (!saw_canvas)
                return GV3_REL_INVALID;
            t = cur_tok(&cur, tok, GV3_REL_MAX_NAME);
            if (t != 1)
                return GV3_REL_INVALID;
            rc = gv3_relate_kind_from_name(tok, &kind);
            if (rc != GV3_REL_OK)
                return rc;
            t = cur_tok(&cur, a, GV3_REL_MAX_NAME);
            if (t != 1)
                return GV3_REL_INVALID;
            t = cur_tok(&cur, b, GV3_REL_MAX_NAME);
            if (t != 1)
                return GV3_REL_INVALID;
            rc = gv3_relate_add(out, kind, a, b);
            if (rc != GV3_REL_OK)
                return rc;
        } else {
            return GV3_REL_INVALID;
        }
    }
    if (!saw_canvas)
        return GV3_REL_INVALID;
    rc = gv3_relate_check(out);
    if (rc != GV3_REL_OK) {
        gv3_relate_clear(out);
        return rc;
    }
    out->parsed = 1;
    out->fingerprint = gv3_relate_fingerprint(out);
    return GV3_REL_OK;
}
