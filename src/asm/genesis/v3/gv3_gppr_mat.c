/* Procedural material-map synthesis for Genesis GPPR. Kernel32 only, no CRT. */
#include "gv3_gppr_mat.h"

static void gppr_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 clamp8(u32 v)
{
    return v > 255u ? 255u : v;
}

static u32 minu32(u32 a, u32 b)
{
    return a < b ? a : b;
}

static u32 maxu32(u32 a, u32 b)
{
    return a > b ? a : b;
}

static u32 mix8(u32 a, u32 b, u32 t)
{
    if (t > 255u)
        t = 255u;
    return (a * (255u - t) + b * t) / 255u;
}

static u32 wet_darken(u32 c, u32 wet)
{
    u32 k;
    if (!wet)
        return c;
    k = 255u - (wet * 96u) / 255u;
    return (c * k) / 255u;
}

static u32 wet_rough(u32 r, u32 wet)
{
    u32 k;
    if (!wet)
        return r;
    k = 255u - (wet * 180u) / 255u;
    return (r * k) / 255u;
}

static int name_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static u32 kind_seed(u32 seed, u32 kind, u32 salt)
{
    u32 h = seed ? seed : 0xA341316Cu;
    h ^= kind * 0x9E3779B9u;
    h ^= salt;
    h ^= h >> 16;
    h *= 0x7FEB352Du;
    h ^= h >> 15;
    return h ? h : 0xC2B2AE35u;
}

static u32 kind_cell(u32 kind, u32 scale)
{
    if (scale)
        return scale;
    if (kind == GV3_GPPR_KIND_MOSS)
        return 12u;
    if (kind == GV3_GPPR_KIND_SAND)
        return 4u;
    if (kind == GV3_GPPR_KIND_WATER_SURFACE)
        return 16u;
    return 8u;
}

static u32 kind_strength(u32 kind, u32 wet)
{
    u32 s;
    if (kind == GV3_GPPR_KIND_STONE || kind == GV3_GPPR_KIND_WET_STONE)
        s = 6u;
    else if (kind == GV3_GPPR_KIND_MOSS)
        s = 4u;
    else if (kind == GV3_GPPR_KIND_SAND)
        s = 3u;
    else
        s = 2u;
    if (wet > 128u && s > 2u)
        s--;
    return s;
}

static int dim_ok(u32 w, u32 h)
{
    u64 pixels;
    if (!w || !h)
        return GV3_GPPR_MAT_INVALID;
    if (w > GV3_GPPR_MAT_MAX_DIM || h > GV3_GPPR_MAT_MAX_DIM)
        return GV3_GPPR_MAT_CAPACITY;
    pixels = (u64)w * (u64)h;
    if (pixels > (u64)GV3_GPPR_MAT_MAX_PIXELS)
        return GV3_GPPR_MAT_CAPACITY;
    return GV3_GPPR_MAT_OK;
}

static int map_rc(int rc)
{
    if (rc == GV3_MAT_OK || rc == GV3_TEX_OK || rc == GV3_NOISE_OK)
        return GV3_GPPR_MAT_OK;
    if (rc == GV3_MAT_CAPACITY || rc == GV3_TEX_CAPACITY || rc == GV3_NOISE_CAPACITY)
        return GV3_GPPR_MAT_CAPACITY;
    if (rc == GV3_MAT_OOM || rc == GV3_TEX_OOM || rc == GV3_NOISE_OOM)
        return GV3_GPPR_MAT_OOM;
    if (rc == GV3_MAT_UNSUPPORTED || rc == GV3_TEX_UNSUPPORTED || rc == GV3_NOISE_UNSUPPORTED)
        return GV3_GPPR_MAT_UNSUPPORTED;
    return GV3_GPPR_MAT_INVALID;
}

int gv3_gppr_mat_kind_supported(u32 kind)
{
    return kind == GV3_GPPR_KIND_STONE || kind == GV3_GPPR_KIND_MOSS || kind == GV3_GPPR_KIND_SAND ||
           kind == GV3_GPPR_KIND_WET_STONE || kind == GV3_GPPR_KIND_WATER_SURFACE;
}

int gv3_gppr_mat_kind_from_name(const char *name, u32 *kind)
{
    if (!kind)
        return GV3_GPPR_MAT_INVALID;
    *kind = GV3_GPPR_KIND_NONE;
    if (!name)
        return GV3_GPPR_MAT_INVALID;
    if (name_eq(name, "stone"))
        *kind = GV3_GPPR_KIND_STONE;
    else if (name_eq(name, "moss"))
        *kind = GV3_GPPR_KIND_MOSS;
    else if (name_eq(name, "sand"))
        *kind = GV3_GPPR_KIND_SAND;
    else if (name_eq(name, "wet_stone"))
        *kind = GV3_GPPR_KIND_WET_STONE;
    else if (name_eq(name, "water_surface"))
        *kind = GV3_GPPR_KIND_WATER_SURFACE;
    else
        return GV3_GPPR_MAT_UNSUPPORTED;
    return GV3_GPPR_MAT_OK;
}

const char *gv3_gppr_mat_kind_name(u32 kind)
{
    if (kind == GV3_GPPR_KIND_STONE)
        return "stone";
    if (kind == GV3_GPPR_KIND_MOSS)
        return "moss";
    if (kind == GV3_GPPR_KIND_SAND)
        return "sand";
    if (kind == GV3_GPPR_KIND_WET_STONE)
        return "wet_stone";
    if (kind == GV3_GPPR_KIND_WATER_SURFACE)
        return "water_surface";
    return 0;
}

u32 gv3_gppr_mat_base_kind(u32 kind)
{
    if (kind == GV3_GPPR_KIND_WATER_SURFACE)
        return GV3_MAT_KIND_GLASS;
    if (gv3_gppr_mat_kind_supported(kind))
        return GV3_MAT_KIND_MATTE;
    return GV3_MAT_KIND_NONE;
}

int gv3_gppr_mat_desc_default(u32 kind, u32 seed, Gv3GpprMatDesc *d)
{
    if (!d)
        return GV3_GPPR_MAT_INVALID;
    gppr_zero(d, sizeof *d);
    if (!gv3_gppr_mat_kind_supported(kind))
        return GV3_GPPR_MAT_UNSUPPORTED;
    d->kind = kind;
    d->seed = seed;
    d->scale = 0;
    if (kind == GV3_GPPR_KIND_MOSS)
        d->wetness = 24u;
    else if (kind == GV3_GPPR_KIND_WET_STONE)
        d->wetness = 200u;
    else if (kind == GV3_GPPR_KIND_WATER_SURFACE)
        d->wetness = 255u;
    else
        d->wetness = 0;
    return GV3_GPPR_MAT_OK;
}

int gv3_gppr_mat_desc_ok(const Gv3GpprMatDesc *d)
{
    if (!d)
        return GV3_GPPR_MAT_INVALID;
    if (!gv3_gppr_mat_kind_supported(d->kind))
        return GV3_GPPR_MAT_UNSUPPORTED;
    if (d->wetness > 255u)
        return GV3_GPPR_MAT_INVALID;
    if (d->scale > 64u)
        return GV3_GPPR_MAT_INVALID;
    if (!gv3_mat_kind_supported(gv3_gppr_mat_base_kind(d->kind)))
        return GV3_GPPR_MAT_UNSUPPORTED;
    return GV3_GPPR_MAT_OK;
}

void gv3_gppr_mat_maps_zero(Gv3GpprMatMaps *maps)
{
    if (!maps)
        return;
    gppr_zero(maps, sizeof *maps);
}

void gv3_gppr_mat_maps_destroy(Gv3GpprMatMaps *maps)
{
    if (!maps)
        return;
    gv3_mat_destroy(&maps->albedo);
    gv3_tex_destroy(&maps->roughness);
    gv3_tex_destroy(&maps->metallic);
    gv3_mat_destroy(&maps->normal);
    gv3_tex_destroy(&maps->displacement);
    maps->w = 0;
    maps->h = 0;
}

static int tex_set_gray(Gv3TexBuf *b, u32 x, u32 y, u32 v)
{
    u64 i;
    if (!b || !b->px || b->bpp != GV3_TEX_BPP_GRAY || x >= b->w || y >= b->h || v > 255u)
        return 0;
    i = (u64)y * (u64)b->w + (u64)x;
    if (i >= (u64)b->bytes)
        return 0;
    b->px[i] = (u8)v;
    return 1;
}

static u32 tex_get_gray(const Gv3TexBuf *b, i64 x, i64 y)
{
    u32 xx, yy;
    u64 i;
    if (!b || !b->px || !b->w || !b->h)
        return 0;
    if (x < 0)
        x = 0;
    if (y < 0)
        y = 0;
    if (x >= (i64)b->w)
        x = (i64)b->w - 1;
    if (y >= (i64)b->h)
        y = (i64)b->h - 1;
    xx = (u32)x;
    yy = (u32)y;
    i = (u64)yy * (u64)b->w + (u64)xx;
    if (i >= (u64)b->bytes)
        return 0;
    return b->px[i];
}

static int sample_tex_noise(u32 seed, u32 cell, u32 w, u32 h, u32 x, u32 y, u32 *n)
{
    u32 r, g, bl;
    int rc;
    if (!n)
        return GV3_GPPR_MAT_INVALID;
    if (cell < 1u)
        cell = 1u;
    if (cell > 64u)
        cell = 64u;
    rc = gv3_tex_eval_op(GV3_TEX_OP_VALUE_NOISE, seed, cell, 0, w, h, x, y, &r, &g, &bl);
    if (rc != GV3_TEX_OK)
        return map_rc(rc);
    *n = r;
    return GV3_GPPR_MAT_OK;
}

static int sample_kind(const Gv3GpprMatDesc *d, u32 w, u32 h, u32 x, u32 y, u32 *ar, u32 *ag, u32 *ab,
                       u32 *rough, u32 *metal, u32 *height)
{
    u32 cell, s0, s1, s2, fbm, rid, grain, cover, fine, warp, t;
    u32 r, g, b, ru, me, ht;
    int rc;

    cell = kind_cell(d->kind, d->scale);
    s0 = kind_seed(d->seed, d->kind, 0x51ED51EDu);
    s1 = kind_seed(d->seed, d->kind, 0xA17A17A1u);
    s2 = kind_seed(d->seed, d->kind, 0xC3A5C85Cu);

    rc = sample_tex_noise(s2, minu32(cell, 8u), w, h, x, y, &grain);
    if (rc != GV3_GPPR_MAT_OK)
        return rc;

    if (d->kind == GV3_GPPR_KIND_SAND) {
        fine = gv3_noise_value(s0, 2u, (i64)x, (i64)y);
        fbm = gv3_noise_fbm(s1, minu32(maxu32(cell, 2u), 64u), 3u, (i64)x, (i64)y);
        ht = (fine + fbm + grain) / 3u;
        r = clamp8(188u + fine / 8u + grain / 20u);
        g = clamp8(162u + fbm / 10u + grain / 24u);
        b = clamp8(108u + fine / 16u);
        ru = clamp8(214u + fine / 12u);
        me = 0;
    } else if (d->kind == GV3_GPPR_KIND_WATER_SURFACE) {
        warp = gv3_noise_warp(s0, minu32(maxu32(cell, 4u), 64u), 4u, (i64)x, (i64)y);
        fbm = gv3_noise_fbm(s1, minu32(maxu32(cell, 8u), 64u), 3u, (i64)x, (i64)y);
        ht = (warp * 2u + fbm) / 3u;
        r = clamp8(16u + warp / 18u);
        g = clamp8(46u + fbm / 8u + grain / 32u);
        b = clamp8(70u + warp / 6u);
        ru = clamp8(14u + (255u - warp) / 28u);
        me = 0;
    } else {
        rid = gv3_noise_ridged(s0, minu32(maxu32(cell, 2u), 64u), 5u, (i64)x, (i64)y);
        fbm = gv3_noise_fbm(s1, minu32(maxu32(cell * 2u, 4u), 64u), 4u, (i64)x, (i64)y);
        ht = (rid * 3u + fbm) / 4u;
        r = clamp8(86u + fbm / 5u + grain / 16u);
        g = clamp8(80u + fbm / 6u + grain / 20u);
        b = clamp8(72u + fbm / 8u);
        ru = clamp8(186u + (255u - rid) / 8u);
        me = ((gv3_tex_hash2(s2, (i64)x, (i64)y) & 31u) == 0u) ? 40u : 0u;
        if (d->kind == GV3_GPPR_KIND_MOSS) {
            cover = gv3_noise_warp(s0 ^ 0x27D4EB2Fu, minu32(maxu32(cell, 4u), 64u), 4u, (i64)x, (i64)y);
            if (cover > 128u) {
                t = (cover - 128u) * 2u;
                if (t > 255u)
                    t = 255u;
                r = mix8(r, 46u, t);
                g = mix8(g, 90u, t);
                b = mix8(b, 34u, t);
                ru = mix8(ru, 214u, t);
                me = mix8(me, 0u, t);
                ht = mix8(ht, cover, t / 2u);
            }
        }
    }

    r = wet_darken(r, d->wetness);
    g = wet_darken(g, d->wetness);
    b = wet_darken(b, d->wetness);
    ru = wet_rough(ru, d->wetness);

    *ar = r;
    *ag = g;
    *ab = b;
    *rough = ru;
    *metal = me;
    *height = ht;
    return GV3_GPPR_MAT_OK;
}

static int write_normals(Gv3GpprMatMaps *maps, u32 kind, u32 wet)
{
    u32 x, y, strength, nr, ng, nb;
    i64 dx, dy, dz;
    Gv3MatVec n, q;
    int rc;

    strength = kind_strength(kind, wet);
    dz = (i64)(96u / strength);
    if (dz < 8)
        dz = 8;
    for (y = 0; y < maps->h; y++) {
        for (x = 0; x < maps->w; x++) {
            dx = (i64)tex_get_gray(&maps->displacement, (i64)x + 1, (i64)y) -
                 (i64)tex_get_gray(&maps->displacement, (i64)x - 1, (i64)y);
            dy = (i64)tex_get_gray(&maps->displacement, (i64)x, (i64)y + 1) -
                 (i64)tex_get_gray(&maps->displacement, (i64)x, (i64)y - 1);
            n.x = -dx * (i64)strength;
            n.y = -dy * (i64)strength;
            n.z = dz * 4;
            rc = gv3_mat_norm_q8(&n, &q);
            if (rc != GV3_MAT_OK)
                return map_rc(rc);
            {
                i64 nx = q.x;
                i64 ny = q.y;
                i64 nz = q.z;
                if (nx < -256)
                    nx = -256;
                if (nx > 256)
                    nx = 256;
                if (ny < -256)
                    ny = -256;
                if (ny > 256)
                    ny = 256;
                if (nz < -256)
                    nz = -256;
                if (nz > 256)
                    nz = 256;
                nr = clamp8((u32)(((nx + 256) * 255) / 512));
                ng = clamp8((u32)(((ny + 256) * 255) / 512));
                nb = clamp8((u32)(((nz + 256) * 255) / 512));
            }
            if (gv3_mat_set_pixel(&maps->normal, x, y, nr, ng, nb) != GV3_MAT_OK)
                return GV3_GPPR_MAT_INVALID;
        }
    }
    return GV3_GPPR_MAT_OK;
}

static u64 fnv_mix(u64 h, u64 v)
{
    u32 i;
    for (i = 0; i < 8u; i++) {
        h ^= (u8)(v & 255ull);
        h *= 1099511628211ull;
        v >>= 8;
    }
    return h;
}

int gv3_gppr_mat_generate(const Gv3GpprMatDesc *d, u32 w, u32 h, Gv3GpprMatMaps *maps)
{
    u32 x, y, ar, ag, ab, rough, metal, height, npix;
    u64 sumr, sumg, sumb, sumru;
    Gv3Material mat;
    int rc;

    if (!maps)
        return GV3_GPPR_MAT_INVALID;
    gv3_gppr_mat_maps_destroy(maps);
    gv3_gppr_mat_maps_zero(maps);
    rc = gv3_gppr_mat_desc_ok(d);
    if (rc != GV3_GPPR_MAT_OK)
        return rc;
    rc = dim_ok(w, h);
    if (rc != GV3_GPPR_MAT_OK)
        return rc;

    rc = map_rc(gv3_mat_create(&maps->albedo, w, h));
    if (rc != GV3_GPPR_MAT_OK)
        goto fail;
    rc = map_rc(gv3_tex_create(&maps->roughness, w, h, GV3_TEX_BPP_GRAY));
    if (rc != GV3_GPPR_MAT_OK)
        goto fail;
    rc = map_rc(gv3_tex_create(&maps->metallic, w, h, GV3_TEX_BPP_GRAY));
    if (rc != GV3_GPPR_MAT_OK)
        goto fail;
    rc = map_rc(gv3_mat_create(&maps->normal, w, h));
    if (rc != GV3_GPPR_MAT_OK)
        goto fail;
    rc = map_rc(gv3_tex_create(&maps->displacement, w, h, GV3_TEX_BPP_GRAY));
    if (rc != GV3_GPPR_MAT_OK)
        goto fail;

    maps->w = w;
    maps->h = h;
    sumr = sumg = sumb = sumru = 0;
    npix = 0;
    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            rc = sample_kind(d, w, h, x, y, &ar, &ag, &ab, &rough, &metal, &height);
            if (rc != GV3_GPPR_MAT_OK)
                goto fail;
            if (gv3_mat_set_pixel(&maps->albedo, x, y, ar, ag, ab) != GV3_MAT_OK)
                goto fail_inv;
            if (!tex_set_gray(&maps->roughness, x, y, rough) || !tex_set_gray(&maps->metallic, x, y, metal) ||
                !tex_set_gray(&maps->displacement, x, y, height))
                goto fail_inv;
            sumr += ar;
            sumg += ag;
            sumb += ab;
            sumru += rough;
            npix++;
        }
    }
    rc = write_normals(maps, d->kind, d->wetness);
    if (rc != GV3_GPPR_MAT_OK)
        goto fail;

    if (!npix)
        goto fail_inv;
    mat.kind = gv3_gppr_mat_base_kind(d->kind);
    mat.albedo_r = (u32)(sumr / npix);
    mat.albedo_g = (u32)(sumg / npix);
    mat.albedo_b = (u32)(sumb / npix);
    mat.roughness = (u32)(sumru / npix);
    mat.opacity = (d->kind == GV3_GPPR_KIND_WATER_SURFACE) ? 96u : 255u;
    if (gv3_mat_params_ok(&mat) != GV3_MAT_OK)
        goto fail_inv;
    return GV3_GPPR_MAT_OK;

fail_inv:
    rc = GV3_GPPR_MAT_INVALID;
fail:
    gv3_gppr_mat_maps_destroy(maps);
    return rc;
}

int gv3_gppr_mat_hash_maps(const Gv3GpprMatMaps *maps, Gv3GpprMatHash *out)
{
    Gv3GpprMatHash h;
    if (!out || !maps || maps->w == 0 || maps->h == 0)
        return GV3_GPPR_MAT_INVALID;
    if (gv3_mat_fnv64(&maps->albedo, &h.albedo) != GV3_MAT_OK)
        return GV3_GPPR_MAT_INVALID;
    if (gv3_tex_fnv64(&maps->roughness, &h.roughness) != GV3_TEX_OK)
        return GV3_GPPR_MAT_INVALID;
    if (gv3_tex_fnv64(&maps->metallic, &h.metallic) != GV3_TEX_OK)
        return GV3_GPPR_MAT_INVALID;
    if (gv3_mat_fnv64(&maps->normal, &h.normal) != GV3_MAT_OK)
        return GV3_GPPR_MAT_INVALID;
    if (gv3_tex_fnv64(&maps->displacement, &h.displacement) != GV3_TEX_OK)
        return GV3_GPPR_MAT_INVALID;
    h.set = 14695981039346656037ull;
    h.set = fnv_mix(h.set, h.albedo);
    h.set = fnv_mix(h.set, h.roughness);
    h.set = fnv_mix(h.set, h.metallic);
    h.set = fnv_mix(h.set, h.normal);
    h.set = fnv_mix(h.set, h.displacement);
    *out = h;
    return GV3_GPPR_MAT_OK;
}

static int put_u32(char *d, u32 cap, u32 *n, u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    if (!d || !n)
        return 0;
    if (!v)
        t[--i] = '0';
    else {
        while (v) {
            t[--i] = (char)('0' + (v % 10u));
            v /= 10u;
        }
    }
    while (i < 11u) {
        if (*n + 1u >= cap)
            return 0;
        d[(*n)++] = t[i++];
    }
    d[*n] = 0;
    return 1;
}

static int write_all(HANDLE h, const void *data, u32 len)
{
    const u8 *p = (const u8 *)data;
    DWORD wr;
    while (len) {
        wr = 0;
        if (!WriteFile(h, p, len, &wr, 0) || !wr)
            return 0;
        p += wr;
        len -= wr;
    }
    return 1;
}

static int write_ppm_header(HANDLE h, u32 w, u32 hgt)
{
    char hdr[32];
    u32 n = 0;
    hdr[n++] = 'P';
    hdr[n++] = '6';
    hdr[n++] = '\n';
    hdr[n] = 0;
    if (!put_u32(hdr, sizeof hdr, &n, w))
        return 0;
    if (n + 1u >= sizeof hdr)
        return 0;
    hdr[n++] = ' ';
    hdr[n] = 0;
    if (!put_u32(hdr, sizeof hdr, &n, hgt))
        return 0;
    if (n + 5u >= sizeof hdr)
        return 0;
    hdr[n++] = '\n';
    hdr[n++] = '2';
    hdr[n++] = '5';
    hdr[n++] = '5';
    hdr[n++] = '\n';
    return write_all(h, hdr, n);
}

int gv3_gppr_mat_write_ppm_rgb(const char *path, const Gv3MatBuf *b)
{
    HANDLE h;
    if (!path || !b || !b->px || b->bpp != GV3_MAT_BPP_RGB || !b->w || !b->h)
        return GV3_GPPR_MAT_INVALID;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_GPPR_MAT_IO;
    if (!write_ppm_header(h, b->w, b->h) || !write_all(h, b->px, b->bytes)) {
        CloseHandle(h);
        return GV3_GPPR_MAT_IO;
    }
    CloseHandle(h);
    return GV3_GPPR_MAT_OK;
}

int gv3_gppr_mat_write_ppm_gray(const char *path, const Gv3TexBuf *b)
{
    HANDLE h;
    u8 *rgb;
    u32 i, n;
    u64 bytes;
    if (!path || !b || !b->px || b->bpp != GV3_TEX_BPP_GRAY || !b->w || !b->h)
        return GV3_GPPR_MAT_INVALID;
    bytes = (u64)b->w * (u64)b->h * 3ull;
    if (bytes > 0xFFFFFFFFull)
        return GV3_GPPR_MAT_CAPACITY;
    n = (u32)bytes;
    rgb = (u8 *)VirtualAlloc(0, (SIZE_T)n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rgb)
        return GV3_GPPR_MAT_OOM;
    for (i = 0; i < b->bytes; i++) {
        rgb[i * 3u] = b->px[i];
        rgb[i * 3u + 1u] = b->px[i];
        rgb[i * 3u + 2u] = b->px[i];
    }
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) {
        VirtualFree(rgb, 0, MEM_RELEASE);
        return GV3_GPPR_MAT_IO;
    }
    if (!write_ppm_header(h, b->w, b->h) || !write_all(h, rgb, n)) {
        CloseHandle(h);
        VirtualFree(rgb, 0, MEM_RELEASE);
        return GV3_GPPR_MAT_IO;
    }
    CloseHandle(h);
    VirtualFree(rgb, 0, MEM_RELEASE);
    return GV3_GPPR_MAT_OK;
}
