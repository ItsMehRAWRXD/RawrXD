/* Original integer lighting, contact shadows, and perspective. Kernel32 only, no CRT.
   Canonical genesis already supplies memcpy/memset from gv3_rt.asm. */ 
#include "gv3_light.h"

typedef struct {
    i64 n;
    i64 d;
} LightRat;

typedef struct {
    u32 hit;
    u32 shape;
    LightRat t;
    i64 px;
    i64 py;
    i64 pz;
    i64 nx;
    i64 ny;
    i64 nz;
} LightIsect;

static void light_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 light_mul_ok(u32 a, u32 b, u32 *out)
{
    u64 v = (u64)a * (u64)b;
    if (v > 0xFFFFFFFFull)
        return 0;
    *out = (u32)v;
    return 1;
}

static i64 iabs64(i64 v)
{
    return v < 0 ? -v : v;
}

static i64 imax64(i64 a, i64 b)
{
    return a > b ? a : b;
}

static int coord_ok(i64 v)
{
    return iabs64(v) <= (i64)GV3_LIGHT_COORD_LIM;
}

static int color_ok(u32 v)
{
    return v <= 255u;
}

static int buf_ok(const Gv3LightBuf *b)
{
    u32 pixels, bytes;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (b->w > GV3_LIGHT_MAX_DIM || b->h > GV3_LIGHT_MAX_DIM)
        return 0;
    if (b->bpp != GV3_LIGHT_BPP_RGB)
        return 0;
    if (!light_mul_ok(b->w, b->h, &pixels) || pixels > GV3_LIGHT_MAX_PIXELS)
        return 0;
    if (!light_mul_ok(pixels, b->bpp, &bytes) || bytes != b->bytes)
        return 0;
    return 1;
}

static int pix_off(const Gv3LightBuf *b, u32 x, u32 y, u32 *off)
{
    u64 i;
    if (!b || !off || x >= b->w || y >= b->h)
        return 0;
    i = ((u64)y * (u64)b->w + (u64)x) * 3ull;
    if (i > 0xFFFFFFFFull || i + 3ull > (u64)b->bytes)
        return 0;
    *off = (u32)i;
    return 1;
}

static int rat_fix(LightRat *t)
{
    if (!t || t->d == 0)
        return 0;
    if (t->d < 0) {
        t->n = -t->n;
        t->d = -t->d;
    }
    return 1;
}

static int rat_cmp(LightRat a, LightRat b)
{
    i64 l, r;
    if (!rat_fix(&a) || !rat_fix(&b))
        return 0;
    l = a.n * b.d;
    r = b.n * a.d;
    if (l < r)
        return -1;
    if (l > r)
        return 1;
    return 0;
}

static int rat_pos(LightRat t)
{
    if (!rat_fix(&t))
        return 0;
    return t.n > 0;
}

u64 gv3_light_isqrt(u64 n)
{
    u64 x, y;
    if (!n)
        return 0;
    x = n;
    y = (x + 1ull) >> 1;
    while (y < x) {
        x = y;
        y = (x + n / x) >> 1;
    }
    return x;
}

int gv3_light_shadow_supported(u32 mode)
{
    return mode == GV3_LIGHT_SHADOW_NONE || mode == GV3_LIGHT_SHADOW_HARD ||
           mode == GV3_LIGHT_SHADOW_SOFT;
}

int gv3_light_shape_supported(u32 kind)
{
    return kind == GV3_LIGHT_SHAPE_SPHERE || kind == GV3_LIGHT_SHAPE_BOX;
}

int gv3_light_ground_supported(u32 mode)
{
    return mode == GV3_LIGHT_GROUND_OFF || mode == GV3_LIGHT_GROUND_ON;
}

int gv3_light_create(Gv3LightBuf *b, u32 w, u32 h)
{
    u32 pixels, bytes;
    void *px;
    if (!b)
        return GV3_LIGHT_INVALID;
    if (b->owned && b->px)
        gv3_light_destroy(b);
    light_zero(b, sizeof *b);
    if (!w || !h)
        return GV3_LIGHT_INVALID;
    if (w > GV3_LIGHT_MAX_DIM || h > GV3_LIGHT_MAX_DIM)
        return GV3_LIGHT_CAPACITY;
    if (!light_mul_ok(w, h, &pixels) || pixels > GV3_LIGHT_MAX_PIXELS)
        return GV3_LIGHT_CAPACITY;
    if (!light_mul_ok(pixels, GV3_LIGHT_BPP_RGB, &bytes) || !bytes)
        return GV3_LIGHT_CAPACITY;
    px = VirtualAlloc(0, (SIZE_T)bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!px)
        return GV3_LIGHT_OOM;
    b->w = w;
    b->h = h;
    b->bpp = GV3_LIGHT_BPP_RGB;
    b->bytes = bytes;
    b->px = (u8 *)px;
    b->owned = 1;
    light_zero(b->px, bytes);
    return GV3_LIGHT_OK;
}

void gv3_light_destroy(Gv3LightBuf *b)
{
    if (!b)
        return;
    if (b->owned && b->px)
        VirtualFree(b->px, 0, MEM_RELEASE);
    light_zero(b, sizeof *b);
}

int gv3_light_bind_rgb(Gv3LightBuf *b, u8 *px, u32 w, u32 h, u32 nbytes)
{
    u32 pixels, bytes;
    if (!b)
        return GV3_LIGHT_INVALID;
    if (b->owned && b->px)
        gv3_light_destroy(b);
    light_zero(b, sizeof *b);
    if (!px || !w || !h)
        return GV3_LIGHT_INVALID;
    if (w > GV3_LIGHT_MAX_DIM || h > GV3_LIGHT_MAX_DIM)
        return GV3_LIGHT_CAPACITY;
    if (!light_mul_ok(w, h, &pixels) || pixels > GV3_LIGHT_MAX_PIXELS)
        return GV3_LIGHT_CAPACITY;
    if (!light_mul_ok(pixels, GV3_LIGHT_BPP_RGB, &bytes) || bytes != nbytes)
        return GV3_LIGHT_INVALID;
    b->w = w;
    b->h = h;
    b->bpp = GV3_LIGHT_BPP_RGB;
    b->bytes = bytes;
    b->px = px;
    b->owned = 0;
    return GV3_LIGHT_OK;
}

int gv3_light_fill_rgb(Gv3LightBuf *b, u32 r, u32 g, u32 bl)
{
    u32 i;
    if (!buf_ok(b) || !color_ok(r) || !color_ok(g) || !color_ok(bl))
        return GV3_LIGHT_INVALID;
    for (i = 0; i < b->bytes; i += 3u) {
        b->px[i] = (u8)r;
        b->px[i + 1u] = (u8)g;
        b->px[i + 2u] = (u8)bl;
    }
    return GV3_LIGHT_OK;
}

int gv3_light_pixel(const Gv3LightBuf *b, u32 x, u32 y, u32 *r, u32 *g, u32 *bl)
{
    u32 i;
    if (!r || !g || !bl || !buf_ok(b))
        return GV3_LIGHT_INVALID;
    if (!pix_off(b, x, y, &i))
        return GV3_LIGHT_INVALID;
    *r = b->px[i];
    *g = b->px[i + 1];
    *bl = b->px[i + 2];
    return GV3_LIGHT_OK;
}

int gv3_light_set_pixel(Gv3LightBuf *b, u32 x, u32 y, u32 r, u32 g, u32 bl)
{
    u32 i;
    if (!buf_ok(b) || !color_ok(r) || !color_ok(g) || !color_ok(bl))
        return GV3_LIGHT_INVALID;
    if (!pix_off(b, x, y, &i))
        return GV3_LIGHT_INVALID;
    b->px[i] = (u8)r;
    b->px[i + 1u] = (u8)g;
    b->px[i + 2u] = (u8)bl;
    return GV3_LIGHT_OK;
}

int gv3_light_fnv64(const Gv3LightBuf *b, u64 *out)
{
    u64 h = 14695981039346656037ull;
    u32 i;
    if (!out || !buf_ok(b))
        return GV3_LIGHT_INVALID;
    for (i = 0; i < b->bytes; i++) {
        h ^= b->px[i];
        h *= 1099511628211ull;
    }
    *out = h;
    return GV3_LIGHT_OK;
}

int gv3_light_validate_rig(const Gv3LightRig *rig)
{
    if (!rig)
        return GV3_LIGHT_INVALID;
    if (!color_ok(rig->amb) || !color_ok(rig->dir) || !color_ok(rig->lr) || !color_ok(rig->lg) ||
        !color_ok(rig->lb))
        return GV3_LIGHT_INVALID;
    if (!coord_ok(rig->lx) || !coord_ok(rig->ly) || !coord_ok(rig->lz))
        return GV3_LIGHT_INVALID;
    if (!rig->lx && !rig->ly && !rig->lz)
        return GV3_LIGHT_INVALID;
    if (!gv3_light_shadow_supported(rig->shadow))
        return GV3_LIGHT_UNSUPPORTED;
    if (rig->shadow == GV3_LIGHT_SHADOW_SOFT) {
        if (rig->soft_r < 1u || rig->soft_r > GV3_LIGHT_MAX_SOFT)
            return GV3_LIGHT_INVALID;
    }
    return GV3_LIGHT_OK;
}

static int cam_ok(const Gv3LightCam *cam)
{
    if (!cam)
        return 0;
    if (!coord_ok(cam->ox) || !coord_ok(cam->oy) || !coord_ok(cam->oz))
        return 0;
    if (cam->focal < 1 || cam->focal > (i64)GV3_LIGHT_MAX_FOCAL)
        return 0;
    if (iabs64(cam->cx) > (i64)GV3_LIGHT_COORD_LIM || iabs64(cam->cy) > (i64)GV3_LIGHT_COORD_LIM)
        return 0;
    return 1;
}

static int shape_ok(const Gv3LightShape *s)
{
    if (!s)
        return GV3_LIGHT_INVALID;
    if (!gv3_light_shape_supported(s->kind))
        return GV3_LIGHT_UNSUPPORTED;
    if (!color_ok(s->ar) || !color_ok(s->ag) || !color_ok(s->ab))
        return GV3_LIGHT_INVALID;
    if (!coord_ok(s->x) || !coord_ok(s->y) || !coord_ok(s->z))
        return GV3_LIGHT_INVALID;
    if (s->kind == GV3_LIGHT_SHAPE_SPHERE) {
        if (s->r < 1 || s->r > (i64)GV3_LIGHT_MAX_RADIUS)
            return GV3_LIGHT_INVALID;
        return GV3_LIGHT_OK;
    }
    if (!coord_ok(s->x1) || !coord_ok(s->y1) || !coord_ok(s->z1))
        return GV3_LIGHT_INVALID;
    if (s->x1 <= s->x || s->y1 <= s->y || s->z1 <= s->z)
        return GV3_LIGHT_INVALID;
    return GV3_LIGHT_OK;
}

int gv3_light_validate_scene(const Gv3LightScene *sc)
{
    u32 i;
    int rc;
    if (!sc)
        return GV3_LIGHT_INVALID;
    if (!cam_ok(&sc->cam))
        return GV3_LIGHT_INVALID;
    rc = gv3_light_validate_rig(&sc->rig);
    if (rc != GV3_LIGHT_OK)
        return rc;
    if (!gv3_light_ground_supported(sc->ground))
        return GV3_LIGHT_UNSUPPORTED;
    if (sc->ground == GV3_LIGHT_GROUND_ON) {
        if (!coord_ok(sc->gy) || !color_ok(sc->gr) || !color_ok(sc->gg) || !color_ok(sc->gb))
            return GV3_LIGHT_INVALID;
    }
    if (!color_ok(sc->bg_r) || !color_ok(sc->bg_g) || !color_ok(sc->bg_b))
        return GV3_LIGHT_INVALID;
    if (sc->nshape > GV3_LIGHT_MAX_SHAPES)
        return GV3_LIGHT_CAPACITY;
    for (i = 0; i < sc->nshape; i++) {
        rc = shape_ok(&sc->shape[i]);
        if (rc != GV3_LIGHT_OK)
            return rc;
    }
    return GV3_LIGHT_OK;
}

int gv3_light_project(const Gv3LightCam *cam, i64 x, i64 y, i64 z, i64 *sx, i64 *sy)
{
    i64 dz;
    if (!sx || !sy || !cam_ok(cam) || !coord_ok(x) || !coord_ok(y) || !coord_ok(z))
        return GV3_LIGHT_INVALID;
    dz = z - cam->oz;
    if (dz <= 0)
        return GV3_LIGHT_INVALID;
    *sx = cam->cx + ((x - cam->ox) * cam->focal) / dz;
    *sy = cam->cy - ((y - cam->oy) * cam->focal) / dz;
    return GV3_LIGHT_OK;
}

int gv3_light_lambert(i64 nx, i64 ny, i64 nz, i64 lx, i64 ly, i64 lz, u32 *out)
{
    i64 dot, n2, l2;
    u64 prod, den;
    if (!out)
        return GV3_LIGHT_INVALID;
    n2 = nx * nx + ny * ny + nz * nz;
    l2 = lx * lx + ly * ly + lz * lz;
    if (n2 <= 0 || l2 <= 0)
        return GV3_LIGHT_INVALID;
    dot = nx * lx + ny * ly + nz * lz;
    if (dot <= 0) {
        *out = 0;
        return GV3_LIGHT_OK;
    }
    prod = (u64)n2 * (u64)l2;
    den = gv3_light_isqrt(prod);
    if (!den)
        return GV3_LIGHT_INVALID;
    *out = (u32)(((u64)dot * 255ull) / den);
    if (*out > 255u)
        *out = 255u;
    return GV3_LIGHT_OK;
}

int gv3_light_shade(u32 ar, u32 ag, u32 ab, u32 amb, u32 dir, u32 lambert, u32 vis, u32 lr, u32 lg,
                    u32 lb, u32 *r, u32 *g, u32 *bl)
{
    u32 diff, inten, cr, cg, cb;
    if (!r || !g || !bl)
        return GV3_LIGHT_INVALID;
    if (!color_ok(ar) || !color_ok(ag) || !color_ok(ab) || !color_ok(amb) || !color_ok(dir) ||
        !color_ok(lambert) || !color_ok(vis) || !color_ok(lr) || !color_ok(lg) || !color_ok(lb))
        return GV3_LIGHT_INVALID;
    diff = (dir * lambert) / 255u;
    diff = (diff * vis) / 255u;
    inten = amb + diff;
    if (inten > 255u)
        inten = 255u;
    cr = (lr * inten) / 255u;
    cg = (lg * inten) / 255u;
    cb = (lb * inten) / 255u;
    *r = (ar * cr) / 255u;
    *g = (ag * cg) / 255u;
    *bl = (ab * cb) / 255u;
    return GV3_LIGHT_OK;
}

int gv3_light_soft_basis(i64 lx, i64 ly, i64 lz, i64 *ux, i64 *uy, i64 *uz, i64 *vx, i64 *vy, i64 *vz)
{
    i64 ax, ay, az, um, vm;
    i64 rx, ry, rz;
    if (!ux || !uy || !uz || !vx || !vy || !vz)
        return GV3_LIGHT_INVALID;
    if (!lx && !ly && !lz)
        return GV3_LIGHT_INVALID;
    ax = 1;
    ay = 0;
    az = 0;
    if (iabs64(ly) < iabs64(lx) && iabs64(ly) <= iabs64(lz)) {
        ax = 0;
        ay = 1;
        az = 0;
    } else if (iabs64(lz) < iabs64(lx) && iabs64(lz) < iabs64(ly)) {
        ax = 0;
        ay = 0;
        az = 1;
    }
    rx = ly * az - lz * ay;
    ry = lz * ax - lx * az;
    rz = lx * ay - ly * ax;
    um = imax64(iabs64(rx), imax64(iabs64(ry), iabs64(rz)));
    if (um < 1)
        return GV3_LIGHT_INVALID;
    *ux = (rx * 64) / um;
    *uy = (ry * 64) / um;
    *uz = (rz * 64) / um;
    rx = ly * (*uz) - lz * (*uy);
    ry = lz * (*ux) - lx * (*uz);
    rz = lx * (*uy) - ly * (*ux);
    vm = imax64(iabs64(rx), imax64(iabs64(ry), iabs64(rz)));
    if (vm < 1)
        return GV3_LIGHT_INVALID;
    *vx = (rx * 64) / vm;
    *vy = (ry * 64) / vm;
    *vz = (rz * 64) / vm;
    return GV3_LIGHT_OK;
}

static void hit_point(i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz, LightRat t, i64 *px, i64 *py,
                      i64 *pz)
{
    rat_fix(&t);
    *px = ox + (t.n * dx) / t.d;
    *py = oy + (t.n * dy) / t.d;
    *pz = oz + (t.n * dz) / t.d;
}

static int hit_sphere(i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz, const Gv3LightShape *s,
                      LightIsect *h)
{
    i64 ocx, ocy, ocz, a, b, c, disc, sd, tnum;
    LightRat t;
    if (!dx && !dy && !dz)
        return 0;
    ocx = ox - s->x;
    ocy = oy - s->y;
    ocz = oz - s->z;
    a = dx * dx + dy * dy + dz * dz;
    b = 2 * (ocx * dx + ocy * dy + ocz * dz);
    c = ocx * ocx + ocy * ocy + ocz * ocz - s->r * s->r;
    disc = b * b - 4 * a * c;
    if (disc < 0 || a <= 0)
        return 0;
    sd = (i64)gv3_light_isqrt((u64)disc);
    tnum = -b - sd;
    t.n = tnum;
    t.d = 2 * a;
    if (!rat_pos(t)) {
        tnum = -b + sd;
        t.n = tnum;
        t.d = 2 * a;
        if (!rat_pos(t))
            return 0;
    }
    h->t = t;
    hit_point(ox, oy, oz, dx, dy, dz, t, &h->px, &h->py, &h->pz);
    h->nx = h->px - s->x;
    h->ny = h->py - s->y;
    h->nz = h->pz - s->z;
    if (!h->nx && !h->ny && !h->nz)
        return 0;
    h->hit = GV3_LIGHT_HIT_SPHERE;
    return 1;
}

static int slab_axis(i64 o, i64 d, i64 mn, i64 mx, LightRat *t0, LightRat *t1)
{
    LightRat a, b;
    if (!d) {
        if (o < mn || o > mx)
            return 0;
        t0->n = -1;
        t0->d = 1;
        t1->n = 0x3fffffff;
        t1->d = 1;
        return 1;
    }
    a.n = mn - o;
    a.d = d;
    b.n = mx - o;
    b.d = d;
    rat_fix(&a);
    rat_fix(&b);
    if (rat_cmp(a, b) <= 0) {
        *t0 = a;
        *t1 = b;
    } else {
        *t0 = b;
        *t1 = a;
    }
    return 1;
}

static int hit_box(i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz, const Gv3LightShape *s, LightIsect *h)
{
    LightRat xn, xf, yn, yf, zn, zf, tn, tf;
    u32 axis;
    if (!slab_axis(ox, dx, s->x, s->x1, &xn, &xf))
        return 0;
    if (!slab_axis(oy, dy, s->y, s->y1, &yn, &yf))
        return 0;
    if (!slab_axis(oz, dz, s->z, s->z1, &zn, &zf))
        return 0;
    tn = xn;
    axis = 0;
    if (rat_cmp(yn, tn) > 0) {
        tn = yn;
        axis = 1;
    }
    if (rat_cmp(zn, tn) > 0) {
        tn = zn;
        axis = 2;
    }
    tf = xf;
    if (rat_cmp(yf, tf) < 0)
        tf = yf;
    if (rat_cmp(zf, tf) < 0)
        tf = zf;
    if (rat_cmp(tn, tf) > 0)
        return 0;
    if (!rat_pos(tn)) {
        if (!rat_pos(tf))
            return 0;
        tn = tf;
    }
    if (!rat_pos(tn))
        return 0;
    h->t = tn;
    hit_point(ox, oy, oz, dx, dy, dz, tn, &h->px, &h->py, &h->pz);
    h->nx = 0;
    h->ny = 0;
    h->nz = 0;
    if (axis == 0) {
        if (iabs64(h->px - s->x) <= iabs64(h->px - s->x1))
            h->nx = -1;
        else
            h->nx = 1;
        h->ny = 0;
        h->nz = 0;
    } else if (axis == 1) {
        if (iabs64(h->py - s->y) <= iabs64(h->py - s->y1))
            h->ny = -1;
        else
            h->ny = 1;
        h->nx = 0;
        h->nz = 0;
    } else {
        if (iabs64(h->pz - s->z) <= iabs64(h->pz - s->z1))
            h->nz = -1;
        else
            h->nz = 1;
        h->nx = 0;
        h->ny = 0;
    }
    h->hit = GV3_LIGHT_HIT_BOX;
    return 1;
}

static int hit_ground(i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz, i64 gy, LightIsect *h)
{
    LightRat t;
    (void)dx;
    (void)dz;
    if (!dy)
        return 0;
    t.n = gy - oy;
    t.d = dy;
    if (!rat_pos(t))
        return 0;
    h->t = t;
    hit_point(ox, oy, oz, dx, dy, dz, t, &h->px, &h->py, &h->pz);
    h->nx = 0;
    h->ny = 1;
    h->nz = 0;
    h->hit = GV3_LIGHT_HIT_GROUND;
    return 1;
}

static int closer(const LightIsect *a, const LightIsect *b)
{
    if (!b->hit)
        return a->hit != 0;
    if (!a->hit)
        return 0;
    return rat_cmp(a->t, b->t) < 0;
}

static void nearest_hit(const Gv3LightScene *sc, i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz,
                        int shadows_only, LightIsect *best)
{
    LightIsect cur;
    u32 i;
    light_zero(best, sizeof *best);
    if (!shadows_only && sc->ground == GV3_LIGHT_GROUND_ON) {
        light_zero(&cur, sizeof cur);
        if (hit_ground(ox, oy, oz, dx, dy, dz, sc->gy, &cur))
            *best = cur;
    }
    for (i = 0; i < sc->nshape; i++) {
        light_zero(&cur, sizeof cur);
        cur.shape = i;
        if (sc->shape[i].kind == GV3_LIGHT_SHAPE_SPHERE) {
            if (hit_sphere(ox, oy, oz, dx, dy, dz, &sc->shape[i], &cur) && closer(&cur, best)) {
                cur.shape = i;
                *best = cur;
            }
        } else if (sc->shape[i].kind == GV3_LIGHT_SHAPE_BOX) {
            if (hit_box(ox, oy, oz, dx, dy, dz, &sc->shape[i], &cur) && closer(&cur, best)) {
                cur.shape = i;
                *best = cur;
            }
        }
    }
}

static void shadow_origin(const LightIsect *h, i64 *ox, i64 *oy, i64 *oz)
{
    i64 sx, sy, sz, m;
    *ox = h->px;
    *oy = h->py;
    *oz = h->pz;
    if (h->hit == GV3_LIGHT_HIT_GROUND) {
        *oy += 1;
        return;
    }
    if (h->hit == GV3_LIGHT_HIT_BOX) {
        *ox += h->nx;
        *oy += h->ny;
        *oz += h->nz;
        return;
    }
    sx = h->nx;
    sy = h->ny;
    sz = h->nz;
    m = imax64(iabs64(sx), imax64(iabs64(sy), iabs64(sz)));
    if (m < 1)
        m = 1;
    *ox += sx / m;
    *oy += sy / m;
    *oz += sz / m;
    if (*ox == h->px && *oy == h->py && *oz == h->pz) {
        if (sx)
            *ox += sx > 0 ? 1 : -1;
        else if (sy)
            *oy += sy > 0 ? 1 : -1;
        else
            *oz += sz > 0 ? 1 : -1;
    }
}

static int occluded(const Gv3LightScene *sc, i64 ox, i64 oy, i64 oz, i64 dx, i64 dy, i64 dz)
{
    LightIsect best;
    nearest_hit(sc, ox, oy, oz, dx, dy, dz, 1, &best);
    return best.hit != 0;
}

static int visibility_of(const Gv3LightScene *sc, const LightIsect *h, u32 *vis)
{
    i64 ox, oy, oz, ux, uy, uz, vx, vy, vz;
    i64 sx, sy, dx, dy, dz;
    u32 clear, total;
    int rc;
    if (sc->rig.shadow == GV3_LIGHT_SHADOW_NONE) {
        *vis = 255u;
        return GV3_LIGHT_OK;
    }
    shadow_origin(h, &ox, &oy, &oz);
    if (sc->rig.shadow == GV3_LIGHT_SHADOW_HARD) {
        *vis = occluded(sc, ox, oy, oz, sc->rig.lx, sc->rig.ly, sc->rig.lz) ? 0u : 255u;
        return GV3_LIGHT_OK;
    }
    rc = gv3_light_soft_basis(sc->rig.lx, sc->rig.ly, sc->rig.lz, &ux, &uy, &uz, &vx, &vy, &vz);
    if (rc != GV3_LIGHT_OK)
        return rc;
    clear = 0;
    total = 0;
    for (sy = -1; sy <= 1; sy++) {
        for (sx = -1; sx <= 1; sx++) {
            dx = sc->rig.lx * 64 + sx * (i64)sc->rig.soft_r * ux + sy * (i64)sc->rig.soft_r * vx;
            dy = sc->rig.ly * 64 + sx * (i64)sc->rig.soft_r * uy + sy * (i64)sc->rig.soft_r * vy;
            dz = sc->rig.lz * 64 + sx * (i64)sc->rig.soft_r * uz + sy * (i64)sc->rig.soft_r * vz;
            if (!dx && !dy && !dz)
                return GV3_LIGHT_INVALID;
            total++;
            if (!occluded(sc, ox, oy, oz, dx, dy, dz))
                clear++;
        }
    }
    if (total != GV3_LIGHT_SOFT_SAMPLES)
        return GV3_LIGHT_INVALID;
    *vis = (clear * 255u) / total;
    return GV3_LIGHT_OK;
}

int gv3_light_trace(const Gv3LightScene *sc, u32 px, u32 py, Gv3LightHit *hit)
{
    LightIsect is;
    i64 dx, dy, dz;
    u32 lambert, vis, ar, ag, ab;
    int rc;
    if (!hit)
        return GV3_LIGHT_INVALID;
    light_zero(hit, sizeof *hit);
    rc = gv3_light_validate_scene(sc);
    if (rc != GV3_LIGHT_OK)
        return rc;
    dx = (i64)px - sc->cam.cx;
    dy = sc->cam.cy - (i64)py;
    dz = sc->cam.focal;
    nearest_hit(sc, sc->cam.ox, sc->cam.oy, sc->cam.oz, dx, dy, dz, 0, &is);
    if (!is.hit) {
        hit->hit = GV3_LIGHT_HIT_NONE;
        hit->r = sc->bg_r;
        hit->g = sc->bg_g;
        hit->b = sc->bg_b;
        hit->vis = 255u;
        return GV3_LIGHT_OK;
    }
    rc = gv3_light_lambert(is.nx, is.ny, is.nz, sc->rig.lx, sc->rig.ly, sc->rig.lz, &lambert);
    if (rc != GV3_LIGHT_OK)
        return rc;
    rc = visibility_of(sc, &is, &vis);
    if (rc != GV3_LIGHT_OK)
        return rc;
    if (is.hit == GV3_LIGHT_HIT_GROUND) {
        ar = sc->gr;
        ag = sc->gg;
        ab = sc->gb;
    } else {
        ar = sc->shape[is.shape].ar;
        ag = sc->shape[is.shape].ag;
        ab = sc->shape[is.shape].ab;
    }
    rc = gv3_light_shade(ar, ag, ab, sc->rig.amb, sc->rig.dir, lambert, vis, sc->rig.lr, sc->rig.lg,
                         sc->rig.lb, &hit->r, &hit->g, &hit->b);
    if (rc != GV3_LIGHT_OK)
        return rc;
    hit->hit = is.hit;
    hit->shape = is.shape;
    hit->px = is.px;
    hit->py = is.py;
    hit->pz = is.pz;
    hit->nx = is.nx;
    hit->ny = is.ny;
    hit->nz = is.nz;
    hit->vis = vis;
    hit->lambert = lambert;
    return GV3_LIGHT_OK;
}

int gv3_light_render(Gv3LightBuf *b, const Gv3LightScene *sc)
{
    u32 x, y;
    Gv3LightHit hit;
    int rc;
    if (!buf_ok(b))
        return GV3_LIGHT_INVALID;
    rc = gv3_light_validate_scene(sc);
    if (rc != GV3_LIGHT_OK)
        return rc;
    for (y = 0; y < b->h; y++) {
        for (x = 0; x < b->w; x++) {
            rc = gv3_light_trace(sc, x, y, &hit);
            if (rc != GV3_LIGHT_OK)
                return rc;
            rc = gv3_light_set_pixel(b, x, y, hit.r, hit.g, hit.b);
            if (rc != GV3_LIGHT_OK)
                return rc;
        }
    }
    return GV3_LIGHT_OK;
}
