/* Native JPEG, PNG, BMP, PPM and PCM operations. Kernel32 only, no CRT. */
#include "gv3_media_sem.h"

static u32 rd16be(const u8 *p) { return ((u32)p[0] << 8) | p[1]; }
static u32 rd32be(const u8 *p) { return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3]; }
static u32 rd16le(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8); }
static u32 rd32le(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
static int clamp8(int v) { return v < 0 ? 0 : v > 255 ? 255 : v; }
static u32 adler32(const u8 *p, u32 n) {
    u32 a = 1, b = 0, i;
    for (i = 0; i < n; i++) { a += p[i]; if (a >= 65521) a -= 65521; b += a; if (b >= 65521) b %= 65521; }
    return (b << 16) | a;
}
static int rgb_fit(u32 w, u32 h, u32 cap) {
    u64 need;
    if (!w || !h || w > 16384u || h > 16384u) return 0;
    need = (u64)w * (u64)h * 3ull;
    return need <= cap && need <= 0xFFFFFFFFull;
}
static u32 luma8(u32 r, u32 g, u32 b) { return (r * 77u + g * 150u + b * 29u) >> 8; }

typedef struct { const u8 *p; u32 n, i, bit, acc; } Bits;
static int bget(Bits *b, u32 k, u32 *out) {
    u32 v = 0, i;
    for (i = 0; i < k; i++) {
        if (b->bit == 0) {
            if (b->i >= b->n) return 0;
            b->acc = b->p[b->i++]; b->bit = 8;
        }
        v |= (u32)(b->acc & 1) << i;
        b->acc >>= 1; b->bit--;
    }
    *out = v; return 1;
}
static void balign(Bits *b) { b->bit = 0; }

typedef struct { unsigned short count[16], symbol[288]; } Huff;
static int huff_build(Huff *h, const u8 *len, u32 n) {
    u32 offs[16], i, left = 1;
    gv_zero(h, sizeof *h);
    for (i = 0; i < n; i++) if (len[i] > 15) return 0; else if (len[i]) h->count[len[i]]++;
    for (i = 1; i < 16; i++) { left = (left << 1) - h->count[i]; if ((int)left < 0) return 0; }
    offs[1] = 0;
    for (i = 1; i < 15; i++) offs[i + 1] = offs[i] + h->count[i];
    for (i = 0; i < n; i++) if (len[i]) {
        u32 at = offs[len[i]]++;
        if (at >= 288) return 0;
        h->symbol[at] = (unsigned short)i;
    }
    return 1;
}
static int huff_decode(Bits *b, const Huff *h, u32 *sym) {
    u32 code = 0, first = 0, index = 0, len, got;
    for (len = 1; len < 16; len++) {
        if (!bget(b, 1, &got)) return 0;
        code |= got;
        if (code < first + h->count[len]) { *sym = h->symbol[index + (code - first)]; return 1; }
        index += h->count[len]; first = (first + h->count[len]) << 1; code <<= 1;
    }
    return 0;
}

static const unsigned short LENB[29] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
static const u8 LENX[29] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
static const unsigned short DISTB[30] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
static const u8 DISTX[30] = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };

static int inflate_block(Bits *b, const Huff *lh, const Huff *dh, u8 *out, u32 cap, u32 *on) {
    for (;;) {
        u32 sym, extra, len, dist, i;
        if (!huff_decode(b, lh, &sym)) return 0;
        if (sym < 256) { if (*on >= cap) return 0; out[(*on)++] = (u8)sym; continue; }
        if (sym == 256) return 1;
        if (sym > 285) return 0;
        extra = LENX[sym - 257]; len = LENB[sym - 257];
        if (extra && !bget(b, extra, &extra)) return 0; else if (!LENX[sym - 257]) extra = 0;
        len += extra;
        if (!huff_decode(b, dh, &sym) || sym > 29) return 0;
        extra = DISTX[sym]; dist = DISTB[sym];
        if (extra && !bget(b, extra, &extra)) return 0; else if (!DISTX[sym]) extra = 0;
        dist += extra;
        if (dist > *on || *on + len > cap) return 0;
        for (i = 0; i < len; i++) out[*on + i] = out[*on - dist + i];
        *on += len;
    }
}

static int inflate_zlib(const u8 *in, u32 n, u8 *out, u32 cap, u32 *on) {
    Bits b; u32 last = 0, type, i; Huff lh, dh; u8 ll[288], dl[32];
    if (n < 6) return 0;
    if ((in[0] & 0x0F) != 8) return 0;
    if (((((u32)in[0] << 8) | in[1]) % 31u) != 0) return 0;
    if (in[1] & 0x20) return 0;
    b.p = in + 2; b.n = n - 6; b.i = 0; b.bit = 0; b.acc = 0; *on = 0;
    do {
        if (!bget(&b, 1, &last) || !bget(&b, 2, &type)) return 0;
        if (type == 0) {
            u32 len, nlen;
            balign(&b);
            if (b.i + 4 > b.n) return 0;
            len = (u32)b.p[b.i] | ((u32)b.p[b.i + 1] << 8);
            nlen = (u32)b.p[b.i + 2] | ((u32)b.p[b.i + 3] << 8);
            b.i += 4;
            if ((len ^ 0xFFFFu) != nlen || b.i + len > b.n || *on + len > cap) return 0;
            gv_copy(out + *on, b.p + b.i, len); b.i += len; *on += len;
        } else if (type == 1 || type == 2) {
            if (type == 1) {
                for (i = 0; i < 144; i++) ll[i] = 8;
                for (; i < 256; i++) ll[i] = 9;
                for (; i < 280; i++) ll[i] = 7;
                for (; i < 288; i++) ll[i] = 8;
                for (i = 0; i < 32; i++) dl[i] = 5;
            } else {
                static const u8 ord[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
                u8 cl[19]; Huff ch; u32 hlit, hdist, hclen, v, filled = 0;
                if (!bget(&b, 5, &hlit) || !bget(&b, 5, &hdist) || !bget(&b, 4, &hclen)) return 0;
                hlit += 257; hdist += 1; hclen += 4;
                gv_zero(cl, sizeof cl);
                for (i = 0; i < hclen; i++) { if (!bget(&b, 3, &v)) return 0; cl[ord[i]] = (u8)v; }
                if (!huff_build(&ch, cl, 19)) return 0;
                while (filled < hlit + hdist) {
                    if (!huff_decode(&b, &ch, &v)) return 0;
                    if (v < 16) {
                        if (filled < hlit) ll[filled] = (u8)v; else dl[filled - hlit] = (u8)v;
                        filled++;
                    } else {
                        u32 rep = 0, prev = filled ? (filled - 1 < hlit ? ll[filled - 1] : dl[filled - 1 - hlit]) : 0, k;
                        if (v == 16) { if (!filled || !bget(&b, 2, &rep)) return 0; rep += 3; }
                        else if (v == 17) { if (!bget(&b, 3, &rep)) return 0; rep += 3; prev = 0; }
                        else { if (!bget(&b, 7, &rep)) return 0; rep += 11; prev = 0; }
                        if (filled + rep > hlit + hdist) return 0;
                        for (k = 0; k < rep; k++, filled++) { if (filled < hlit) ll[filled] = (u8)prev; else dl[filled - hlit] = (u8)prev; }
                    }
                }
                for (i = hlit; i < 288; i++) ll[i] = 0;
                for (i = hdist; i < 32; i++) dl[i] = 0;
            }
            if (!huff_build(&lh, ll, 288) || !huff_build(&dh, dl, 32)) return 0;
            if (!inflate_block(&b, &lh, &dh, out, cap, on)) return 0;
        } else return 0;
    } while (!last);
    if (adler32(out, *on) != rd32be(in + n - 4)) return 0;
    return 1;
}

static int paeth(int a, int b, int c) {
    int p = a + b - c, pa = p > a ? p - a : a - p, pb = p > b ? p - b : b - p, pc = p > c ? p - c : c - p;
    if (pa <= pb && pa <= pc) return a;
    return pb <= pc ? b : c;
}

int gv3_png_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h) {
    u32 i = 8, width = 0, height = 0, depth = 0, ctype = 0, inter = 0, bpp = 0, raw_n, y, x, idat_n = 0;
    u32 saw_ihdr = 0, saw_iend = 0, pal_n = 0, stride;
    u8 pal[768], *idat = 0, *raw = 0, *prev, *cur;
    if (!in || !rgb || !w || !h || n < 8) return 0;
    if (in[0] != 137 || in[1] != 80 || in[2] != 78 || in[3] != 71 || in[4] != 13 || in[5] != 10 || in[6] != 26 || in[7] != 10) return 0;
    gv_zero(pal, sizeof pal);
    while (i + 12 <= n) {
        u32 len = rd32be(in + i), t0 = in[i + 4], t1 = in[i + 5], t2 = in[i + 6], t3 = in[i + 7];
        const u8 *data = in + i + 8;
        if (len > n || i + 12 + len > n) { gv_free(idat); return 0; }
        if (gv3_crc32_masm(in + i + 4, 4 + len) != rd32be(in + i + 8 + len)) { gv_free(idat); return 0; }
        if (t0 == 'I' && t1 == 'H' && t2 == 'D' && t3 == 'R') {
            if (saw_ihdr || len != 13) { gv_free(idat); return 0; }
            width = rd32be(data); height = rd32be(data + 4); depth = data[8]; ctype = data[9]; inter = data[12];
            if (data[10] || data[11] || inter) { gv_free(idat); return 0; }
            saw_ihdr = 1;
        } else if (t0 == 'P' && t1 == 'L' && t2 == 'T' && t3 == 'E') {
            if (!saw_ihdr || !len || (len % 3) || len > 768) { gv_free(idat); return 0; }
            gv_copy(pal, data, len); pal_n = len / 3;
        } else if (t0 == 'I' && t1 == 'D' && t2 == 'A' && t3 == 'T') {
            u8 *nbuf;
            if (!saw_ihdr || saw_iend) { gv_free(idat); return 0; }
            nbuf = (u8 *)gv_alloc(idat_n + len);
            if (!nbuf) { gv_free(idat); return 0; }
            if (idat) { gv_copy(nbuf, idat, idat_n); gv_free(idat); }
            gv_copy(nbuf + idat_n, data, len); idat = nbuf; idat_n += len;
        } else if (t0 == 'I' && t1 == 'E' && t2 == 'N' && t3 == 'D') {
            if (len) { gv_free(idat); return 0; }
            saw_iend = 1; break;
        }
        i += 12 + len;
    }
    if (!saw_ihdr || !saw_iend || !width || !height || depth != 8 || inter || !idat) { gv_free(idat); return 0; }
    if (ctype == 0) bpp = 1;
    else if (ctype == 2) bpp = 3;
    else if (ctype == 3) { if (!pal_n) { gv_free(idat); return 0; } bpp = 1; }
    else if (ctype == 4) bpp = 2;
    else if (ctype == 6) bpp = 4;
    else { gv_free(idat); return 0; }
    if (!rgb_fit(width, height, rgbcap)) { gv_free(idat); return 0; }
    stride = width * bpp;
    if (stride / bpp != width) { gv_free(idat); return 0; }
    {
        u64 expect64 = (u64)height * (1ull + stride);
        u32 expect, got = 0;
        if (expect64 > 0x7FFFFFFFull) { gv_free(idat); return 0; }
        expect = (u32)expect64; raw_n = expect;
        raw = (u8 *)gv_alloc(raw_n);
        if (!raw || !inflate_zlib(idat, idat_n, raw, raw_n, &got) || got != expect) { gv_free(idat); gv_free(raw); return 0; }
    }
    gv_free(idat);
    prev = 0;
    for (y = 0; y < height; y++) {
        u32 f = raw[y * (1 + stride)];
        cur = raw + y * (1 + stride) + 1;
        for (x = 0; x < stride; x++) {
            int a = x >= bpp ? cur[x - bpp] : 0, b = prev ? prev[x] : 0, c = (prev && x >= bpp) ? prev[x - bpp] : 0, v = cur[x];
            if (f == 1) v += a; else if (f == 2) v += b; else if (f == 3) v += (a + b) / 2; else if (f == 4) v += paeth(a, b, c); else if (f) { gv_free(raw); return 0; }
            cur[x] = (u8)v;
        }
        for (x = 0; x < width; x++) {
            u8 r, g, b, *d = rgb + (y * width + x) * 3;
            if (ctype == 0) { r = g = b = cur[x]; }
            else if (ctype == 2) { r = cur[x * 3]; g = cur[x * 3 + 1]; b = cur[x * 3 + 2]; }
            else if (ctype == 3) {
                u32 idx = cur[x];
                if (idx >= pal_n) { gv_free(raw); return 0; }
                r = pal[idx * 3]; g = pal[idx * 3 + 1]; b = pal[idx * 3 + 2];
            }
            else if (ctype == 4) { r = g = b = cur[x * 2]; }
            else { r = cur[x * 4]; g = cur[x * 4 + 1]; b = cur[x * 4 + 2]; }
            d[0] = r; d[1] = g; d[2] = b;
        }
        prev = cur;
    }
    gv_free(raw); *w = width; *h = height; return 1;
}

typedef struct { u8 bits[17]; u8 val[256]; } JHuff;
typedef struct {
    const u8 *p; u32 n, i, acc, bits;
    u8 q[4][64]; JHuff hdc[4], hac[4];
    u32 w, h, ncomp, cid[4], hs[4], vs[4], tq[4], td[4], ta[4], rst;
    u8 saw_q[4], saw_dc[4], saw_ac[4], saw_sof;
    int pred[4];
} Jpeg;

static const u8 ZZ[64] = {
    0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28,
    35,42,49,56,57,50,43,36,29,22,15,23,30,37,44,51,58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63
};

static int jbyte(Jpeg *j, u8 *b) {
    if (j->i >= j->n) return 0;
    *b = j->p[j->i++];
    if (*b == 0xFF) {
        u8 n;
        if (j->i >= j->n) return 0;
        n = j->p[j->i++];
        if (n == 0) *b = 0xFF;
        else { j->i -= 2; return 0; }
    }
    return 1;
}
static int jbit(Jpeg *j, u32 k, int *v) {
    u32 r = 0, i;
    for (i = 0; i < k; i++) {
        if (!j->bits) { u8 b; if (!jbyte(j, &b)) return 0; j->acc = b; j->bits = 8; }
        r = (r << 1) | ((j->acc >> 7) & 1); j->acc <<= 1; j->bits--;
    }
    *v = (int)r; return 1;
}
static int jhuff(Jpeg *j, JHuff *h, int *v) {
    int code = 0, first = 0, index = 0, len, b;
    for (len = 1; len <= 16; len++) {
        if (!jbit(j, 1, &b)) return 0;
        code = (code << 1) | b;
        if (h->bits[len] && code - first < (int)h->bits[len]) { *v = h->val[index + (code - first)]; return 1; }
        index += h->bits[len]; first = (first + h->bits[len]) << 1;
    }
    return 0;
}
static int jrecv(Jpeg *j, int s) {
    int v; if (!s) return 0; if (!jbit(j, (u32)s, &v)) return 0;
    if (v < (1 << (s - 1))) v += (-1 << s) + 1;
    return v;
}
static void jidct(int *blk, u8 *out, int stride) {
    static const int C[8][8] = {
        { 256, 256, 256, 256, 256, 256, 256, 256 },
        { 362, 302, 196, 66, -66, -196, -302, -362 },
        { 334, 139, -139, -334, -334, -139, 139, 334 },
        { 302, -66, -362, -196, 196, 362, 66, -302 },
        { 256, -256, -256, 256, 256, -256, -256, 256 },
        { 196, -362, 66, 302, -302, -66, 362, -196 },
        { 139, -334, 334, -139, -139, 334, -334, 139 },
        { 66, -196, 302, -362, 362, -302, 196, -66 }
    };
    int tmp[64], x, y, k;
    for (y = 0; y < 8; y++) for (x = 0; x < 8; x++) {
        int s = 0; for (k = 0; k < 8; k++) s += C[k][x] * blk[y * 8 + k];
        tmp[y * 8 + x] = s >> 8;
    }
    for (x = 0; x < 8; x++) for (y = 0; y < 8; y++) {
        int s = 0; for (k = 0; k < 8; k++) s += C[k][y] * tmp[k * 8 + x];
        out[y * stride + x] = (u8)clamp8((s >> 8) + 128);
    }
}
static int jblock(Jpeg *j, u32 c, u8 *plane, u32 stride, u32 x0, u32 y0) {
    int blk[64], dc, k; u8 spat[64];
    gv_zero(blk, sizeof blk);
    if (!jhuff(j, &j->hdc[j->td[c]], &dc)) return 0;
    j->pred[c] += jrecv(j, dc); blk[0] = j->pred[c] * j->q[j->tq[c]][0];
    for (k = 1; k < 64; ) {
        int rs; if (!jhuff(j, &j->hac[j->ta[c]], &rs)) return 0;
        if (rs == 0) break;
        if ((rs & 15) == 0) { if ((rs >> 4) != 15) return 0; k += 16; continue; }
        k += rs >> 4; if (k > 63) return 0;
        blk[ZZ[k]] = jrecv(j, rs & 15) * j->q[j->tq[c]][ZZ[k]]; k++;
    }
    jidct(blk, spat, 8);
    for (k = 0; k < 8; k++) gv_copy(plane + (y0 + (u32)k) * stride + x0, spat + k * 8, 8);
    return 1;
}
static void jrst(Jpeg *j) {
    j->bits = 0;
    while (j->i + 1 < j->n && j->p[j->i] == 0xFF && j->p[j->i + 1] == 0xFF) j->i++;
    if (j->i + 1 < j->n && j->p[j->i] == 0xFF && j->p[j->i + 1] >= 0xD0 && j->p[j->i + 1] <= 0xD7) j->i += 2;
    j->pred[0] = j->pred[1] = j->pred[2] = j->pred[3] = 0;
}

static int jhuff_ready(const JHuff *h) {
    u32 i, t = 0;
    for (i = 1; i <= 16; i++) t += h->bits[i];
    return t != 0;
}
static int jq_ready(const u8 *q) {
    u32 i;
    for (i = 0; i < 64; i++) if (!q[i]) return 0;
    return 1;
}
static int jpeg_eoi(const Jpeg *j) {
    u32 i = j->i;
    while (i + 1 < j->n) {
        if (j->p[i] == 0xFF && j->p[i + 1] == 0xD9) return 1;
        i++;
    }
    return 0;
}

int gv3_jpeg_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h) {
    Jpeg j; u32 i = 2, maxh = 1, maxv = 1, mcu_w, mcu_h, mx, my, c, stride[4], rows[4], mcus = 0;
    u8 *plane[4] = { 0, 0, 0, 0 };
    if (!in || !rgb || !w || !h || n < 4 || in[0] != 0xFF || in[1] != 0xD8) return 0;
    gv_zero(&j, sizeof j); j.p = in; j.n = n;
    while (i + 1 < n) {
        u8 mk; u32 len;
        if (in[i] != 0xFF) { i++; continue; }
        while (i + 1 < n && in[i] == 0xFF && in[i + 1] == 0xFF) i++;
        if (i + 1 >= n) goto fail;
        mk = in[i + 1]; i += 2;
        if (mk == 0xD9) break;
        if (mk == 0xD8 || (mk >= 0xD0 && mk <= 0xD7) || mk == 0x01) continue;
        if (i + 2 > n) goto fail;
        len = rd16be(in + i); if (len < 2 || i + len > n) goto fail;
        if (mk == 0xDB) {
            u32 p = i + 2;
            while (p < i + len) {
                u32 t = in[p] & 15, k; if ((in[p] >> 4) || t > 3) goto fail; p++;
                for (k = 0; k < 64 && p < i + len; k++) {
                    if (!in[p]) goto fail;
                    j.q[t][ZZ[k]] = in[p++];
                }
                if (k != 64) goto fail;
                j.saw_q[t] = 1;
            }
        } else if (mk == 0xC4) {
            u32 p = i + 2;
            while (p < i + len) {
                u32 tc = in[p] >> 4, th = in[p] & 15, k, tot = 0; JHuff *hh;
                if (th > 3 || tc > 1) goto fail; p++;
                hh = tc ? &j.hac[th] : &j.hdc[th];
                for (k = 1; k <= 16; k++) { if (p >= i + len) goto fail; hh->bits[k] = in[p++]; tot += hh->bits[k]; }
                if (!tot || tot > 256 || p + tot > i + len) goto fail;
                for (k = 0; k < tot; k++) hh->val[k] = in[p++];
                if (tc) j.saw_ac[th] = 1; else j.saw_dc[th] = 1;
            }
        } else if (mk == 0xC0) {
            u32 p = i + 2, k;
            if (j.saw_sof || len < 8 || in[p] != 8) goto fail;
            j.h = rd16be(in + p + 1); j.w = rd16be(in + p + 3); j.ncomp = in[p + 5];
            if (len < 8 + j.ncomp * 3) goto fail;
            if (!rgb_fit(j.w, j.h, rgbcap) || (j.ncomp != 1 && j.ncomp != 3)) goto fail;
            p += 6;
            for (k = 0; k < j.ncomp; k++) {
                j.cid[k] = in[p]; j.hs[k] = in[p + 1] >> 4; j.vs[k] = in[p + 1] & 15; j.tq[k] = in[p + 2]; p += 3;
                if (!j.hs[k] || !j.vs[k] || j.hs[k] > 2 || j.vs[k] > 2 || j.tq[k] > 3) goto fail;
                if (j.hs[k] > maxh) maxh = j.hs[k];
                if (j.vs[k] > maxv) maxv = j.vs[k];
            }
            j.saw_sof = 1;
        } else if (mk == 0xDD) {
            if (len < 4) goto fail;
            j.rst = rd16be(in + i + 2);
        } else if (mk == 0xDA) {
            u32 p = i + 2, ns, k, seen = 0;
            if (!j.saw_sof || !j.w || !j.h || len < 6) goto fail;
            ns = in[p];
            if (ns != j.ncomp || len != 6 + 2 * ns) goto fail;
            p++;
            for (k = 0; k < ns; k++) {
                u32 id = in[p], td = in[p + 1] >> 4, ta = in[p + 1] & 15, cidx, found = 0;
                p += 2;
                if (td > 3 || ta > 3) goto fail;
                for (cidx = 0; cidx < j.ncomp; cidx++) if (j.cid[cidx] == id) {
                    j.td[cidx] = td; j.ta[cidx] = ta; found = 1; seen |= 1u << cidx;
                }
                if (!found) goto fail;
            }
            if (seen != ((1u << j.ncomp) - 1u)) goto fail;
            if (p + 3 > i + len || in[p] != 0 || in[p + 1] != 63 || in[p + 2] != 0) goto fail;
            for (c = 0; c < j.ncomp; c++) {
                if (!j.saw_q[j.tq[c]] || !jq_ready(j.q[j.tq[c]])) goto fail;
                if (!j.saw_dc[j.td[c]] || !jhuff_ready(&j.hdc[j.td[c]])) goto fail;
                if (!j.saw_ac[j.ta[c]] || !jhuff_ready(&j.hac[j.ta[c]])) goto fail;
            }
            mcu_w = (j.w + maxh * 8 - 1) / (maxh * 8);
            mcu_h = (j.h + maxv * 8 - 1) / (maxv * 8);
            for (c = 0; c < j.ncomp; c++) {
                u64 plane_n = (u64)mcu_w * j.hs[c] * 8ull * (u64)mcu_h * j.vs[c] * 8ull;
                if (!mcu_w || !mcu_h || plane_n > 0x10000000ull) goto fail;
                stride[c] = mcu_w * j.hs[c] * 8;
                rows[c] = mcu_h * j.vs[c] * 8;
                plane[c] = (u8 *)gv_alloc(stride[c] * rows[c]);
                if (!plane[c]) goto fail;
                gv_zero(plane[c], stride[c] * rows[c]);
            }
            j.i = i + len; j.bits = 0;
            for (my = 0; my < mcu_h; my++) for (mx = 0; mx < mcu_w; mx++) {
                u32 hv, hh;
                if (j.rst && mcus && (mcus % j.rst) == 0) jrst(&j);
                for (c = 0; c < j.ncomp; c++)
                    for (hv = 0; hv < j.vs[c]; hv++) for (hh = 0; hh < j.hs[c]; hh++)
                        if (!jblock(&j, c, plane[c], stride[c], (mx * j.hs[c] + hh) * 8, (my * j.vs[c] + hv) * 8)) goto fail;
                mcus++;
            }
            if (!jpeg_eoi(&j)) goto fail;
            for (my = 0; my < j.h; my++) for (mx = 0; mx < j.w; mx++) {
                u8 *d = rgb + (my * j.w + mx) * 3;
                u32 yx = mx * j.hs[0] / maxh, yy = my * j.vs[0] / maxv;
                int Y = plane[0][yy * stride[0] + yx], Cb = 0, Cr = 0;
                if (j.ncomp == 3) {
                    u32 cx = mx * j.hs[1] / maxh, cy = my * j.vs[1] / maxv;
                    u32 rx = mx * j.hs[2] / maxh, ry = my * j.vs[2] / maxv;
                    Cb = (int)plane[1][cy * stride[1] + cx] - 128;
                    Cr = (int)plane[2][ry * stride[2] + rx] - 128;
                }
                d[0] = (u8)clamp8(Y + ((Cr * 359) >> 8));
                d[1] = (u8)clamp8(Y - ((Cb * 88 + Cr * 183) >> 8));
                d[2] = (u8)clamp8(Y + ((Cb * 454) >> 8));
            }
            for (c = 0; c < 4; c++) gv_free(plane[c]);
            *w = j.w; *h = j.h; return 1;
        }
        i += len;
    }
fail:
    for (c = 0; c < 4; c++) gv_free(plane[c]);
    return 0;
}

int gv3_bmp_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h) {
    u32 off, bw, bh, bpp, y, x, stride, topdown = 0;
    i64 sh;
    if (!in || !rgb || !w || !h || n < 54 || in[0] != 'B' || in[1] != 'M') return 0;
    off = rd32le(in + 10); bw = rd32le(in + 18); sh = (i64)(int)rd32le(in + 22); bpp = rd16le(in + 28);
    if (rd32le(in + 14) < 40 || rd32le(in + 30) != 0) return 0;
    if (sh < 0) { topdown = 1; sh = -sh; }
    if (sh > 16384) return 0;
    bh = (u32)sh;
    if (bpp != 24 || !rgb_fit(bw, bh, rgbcap)) return 0;
    stride = (bw * 3u + 3u) & ~3u;
    if (!stride || (u64)off + (u64)stride * bh > n) return 0;
    for (y = 0; y < bh; y++) {
        u32 srcy = topdown ? y : (bh - 1 - y);
        const u8 *row = in + off + srcy * stride;
        for (x = 0; x < bw; x++) {
            u32 d = (y * bw + x) * 3;
            rgb[d] = row[x * 3 + 2]; rgb[d + 1] = row[x * 3 + 1]; rgb[d + 2] = row[x * 3];
        }
    }
    *w = bw; *h = bh; return 1;
}

int gv3_ppm_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h) {
    u32 i = 2, vals[3], vi = 0, need;
    if (!in || !rgb || !w || !h || n < 8 || in[0] != 'P' || in[1] != '6') return 0;
    while (i < n && vi < 3) {
        while (i < n && (gv_isspace(in[i]) || in[i] == '#')) {
            if (in[i] == '#') while (i < n && in[i] != '\n') i++;
            else i++;
        }
        if (i >= n || in[i] < '0' || in[i] > '9') return 0;
        vals[vi] = 0;
        while (i < n && in[i] >= '0' && in[i] <= '9') {
            if (vals[vi] > 16384u) return 0;
            vals[vi] = vals[vi] * 10u + (u32)(in[i++] - '0');
        }
        vi++;
    }
    if (vi != 3 || i >= n || !gv_isspace(in[i])) return 0;
    i++;
    if (!rgb_fit(vals[0], vals[1], rgbcap) || vals[2] != 255) return 0;
    need = vals[0] * vals[1] * 3u;
    if (i + need > n) return 0;
    gv_copy(rgb, in + i, need);
    *w = vals[0]; *h = vals[1]; return 1;
}

int gv3_image_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h) {
    if (!in || !n) return 0;
    if (n >= 8 && in[0] == 137 && in[1] == 80) return gv3_png_decode(in, n, rgb, rgbcap, w, h);
    if (n >= 2 && in[0] == 0xFF && in[1] == 0xD8) return gv3_jpeg_decode(in, n, rgb, rgbcap, w, h);
    if (n >= 2 && in[0] == 'B' && in[1] == 'M') return gv3_bmp_decode(in, n, rgb, rgbcap, w, h);
    if (n >= 2 && in[0] == 'P' && in[1] == '6') return gv3_ppm_decode(in, n, rgb, rgbcap, w, h);
    return 0;
}

static int wav_view(const u8 *in, u32 n, const u8 **pcm, u32 *pcm_n, u32 *ch, u32 *rate, u32 *bits) {
    u32 off = 12, fmt = 0, data = 0, data_sz = 0, audio = 0, block;
    if (ch) *ch = 0; if (rate) *rate = 0; if (bits) *bits = 0;
    if (!in || !pcm || !pcm_n || !ch || !rate || !bits || n < 12 || in[0] != 'R' || in[1] != 'I' || in[2] != 'F' || in[3] != 'F') return 0;
    if (in[8] != 'W' || in[9] != 'A' || in[10] != 'V' || in[11] != 'E') return 0;
    {
        u32 riff = rd32le(in + 4);
        if (riff < 4 || (u64)riff + 8ull > n) return 0;
    }
    while (off + 8 <= n) {
        u32 sz = rd32le(in + off + 4);
        if (sz > n || off + 8 + sz > n) return 0;
        if (in[off] == 'f' && in[off + 1] == 'm' && in[off + 2] == 't' && in[off + 3] == ' ') {
            if (sz < 16) return 0;
            audio = rd16le(in + off + 8);
            *ch = rd16le(in + off + 10);
            *rate = rd32le(in + off + 12);
            *bits = rd16le(in + off + 22);
            fmt = 1;
        } else if (in[off] == 'd' && in[off + 1] == 'a' && in[off + 2] == 't' && in[off + 3] == 'a') {
            data = off + 8; data_sz = sz;
        }
        off += 8 + sz + (sz & 1);
        if (off < 8) return 0;
    }
    if (!fmt || !data || audio != 1 || !*ch || !*rate || (*bits != 8 && *bits != 16)) return 0;
    block = (*bits / 8) * *ch;
    if (!block || !data_sz || (data_sz % block)) return 0;
    *pcm = in + data; *pcm_n = data_sz; return 1;
}

int gv3_pcm_measure(const u8 *pcm, u32 nbytes, u32 rate, u32 channels, u32 bits,
                    u32 *duration_ms, u32 *rms, u32 *peak, u32 *samples, u32 *zc, u32 *mean_abs) {
    u32 i, frames, step, z = 0, pk = 0;
    u64 sq = 0, sum = 0;
    int prev = 0;
    if (!pcm || !rate || !channels || (bits != 8 && bits != 16) || !nbytes) return 0;
    step = (bits / 8) * channels;
    if (!step || (nbytes % step)) return 0;
    frames = nbytes / step;
    if (!frames) return 0;
    for (i = 0; i < frames; i++) {
        int s;
        u32 a;
        if (bits == 16) s = (int)(short)rd16le(pcm + i * step);
        else s = ((int)pcm[i * step] - 128) << 8;
        a = (u32)(s < 0 ? -s : s);
        sum += a; sq += (u64)a * (u64)a;
        if (a > pk) pk = a;
        if ((s >= 0) != (prev >= 0)) z++;
        prev = s;
    }
    if (duration_ms) *duration_ms = (u32)(((u64)frames * 1000ull) / rate);
    if (rms) *rms = (u32)gv3_isqrt_u64(sq / frames);
    if (peak) *peak = pk;
    if (samples) *samples = frames;
    if (zc) *zc = z;
    if (mean_abs) *mean_abs = (u32)(sum / frames);
    return 1;
}

/* Frozen feat[8]: duration_ms, mean_abs, zc, peak, then four band abs-sums. */
int gv3_wav_measure(const u8 *in, u32 n, u32 feat[8]) {
    const u8 *pcm; u32 pcm_n, ch, rate, bits, samples, zc = 0, peak = 0, i, band[4] = { 0, 0, 0, 0 };
    u64 sum = 0;
    int prev = 0;
    if (!feat || !wav_view(in, n, &pcm, &pcm_n, &ch, &rate, &bits) || bits != 16) return 0;
    samples = pcm_n / (2 * ch);
    if (!samples) return 0;
    for (i = 0; i < samples; i++) {
        int s = (int)(short)rd16le(pcm + i * 2 * ch);
        u32 a = (u32)(s < 0 ? -s : s), b = i * 4 / samples;
        sum += a; if (a > peak) peak = a; if ((s >= 0) != (prev >= 0)) zc++;
        prev = s; if (b > 3) b = 3; band[b] += a;
    }
    feat[0] = (u32)(((u64)samples * 1000ull) / rate); feat[1] = (u32)(sum / samples); feat[2] = zc; feat[3] = peak;
    feat[4] = band[0]; feat[5] = band[1]; feat[6] = band[2]; feat[7] = band[3];
    return 1;
}

int gv3_wav_speak(const char *text, u8 *out, u32 cap, u32 *n) {
    u32 rate = 8000, i, pos = 44, t = 0, samples = 0;
    if (cap < 44) return 0;
    for (i = 0; text[i]; i++) {
        int c = text[i];
        if (c == '.' || c == ',' || c == '?' || c == '!' || c == ';' || c == ':' || c == '-' || c == '\'') samples += 900;
        else samples += (c == ' ' ? 400 : 720);
    }
    if (44 + samples * 2 > cap) return 0;
    gv_zero(out, 44);
    out[0] = 'R'; out[1] = 'I'; out[2] = 'F'; out[3] = 'F'; out[8] = 'W'; out[9] = 'A'; out[10] = 'V'; out[11] = 'E';
    out[12] = 'f'; out[13] = 'm'; out[14] = 't'; out[15] = ' '; out[16] = 16;
    out[20] = 1; out[22] = 1; out[24] = 0x40; out[25] = 0x1F; out[28] = 0x80; out[29] = 0x3E; out[32] = 2; out[34] = 16;
    out[36] = 'd'; out[37] = 'a'; out[38] = 't'; out[39] = 'a';
    for (i = 0; text[i]; i++) {
        int c = text[i]; u32 len, k, f1 = 180, f2 = 0, noise = 0, stop = 0;
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c == '.' || c == ',' || c == '?' || c == '!' || c == ';' || c == ':' || c == '-' || c == '\'') { len = 900; f1 = 0; }
        else if (c == ' ') { len = 400; f1 = 0; }
        else len = 720;
        if (c == 'a') { f1 = 700; f2 = 1200; }
        else if (c == 'e') { f1 = 500; f2 = 1800; }
        else if (c == 'i' || c == 'y') { f1 = 300; f2 = 2200; }
        else if (c == 'o') { f1 = 500; f2 = 900; }
        else if (c == 'u' || c == 'w') { f1 = 350; f2 = 800; }
        else if (c == 'm' || c == 'n') { f1 = 250; f2 = 400; }
        else if (c == 's' || c == 'f' || c == 'h' || c == 'z' || c == 'x') { noise = 1; f1 = c == 'x' ? 2600 : 1800; }
        else if (c == 'v') { noise = 1; f1 = 900; }
        else if (c == 'r' || c == 'l') { f1 = 420; f2 = 1300; }
        else if (c == 'j' || c == 'c' || c == 'q') { noise = 1; f1 = 2400; }
        else if (c >= '0' && c <= '9') { f1 = 280 + (u32)(c - '0') * 70; f2 = f1 + 400; }
        else if (c == 'p' || c == 'b' || c == 't' || c == 'd' || c == 'k' || c == 'g') { stop = 1; f1 = c == 'k' || c == 'g' ? 220 : 180; }
        else if (c != ' ' && c != '-' && c != '\'' && !(c == '.' || c == ',' || c == '?' || c == '!' || c == ';' || c == ':')) { f1 = 160 + (u32)(c % 12) * 20; f2 = f1 * 2; }
        for (k = 0; k < len; k++, t++) {
            int env = (int)(k < 40 ? k : (len - k < 40 ? len - k : 40));
            int s = 0;
            if (c != ' ' && f1) {
                if (noise) s = (((int)(t * 1103515245u + 12345u) >> 16) & 255) - 128;
                else if (stop) {
                    if (k < 80) s = 0;
                    else s = (((int)(t * 1103515245u + 12345u) >> 16) & 127) - 64;
                } else {
                    s = ((int)((t * f1) % rate) < (int)(rate / 2) ? 1 : -1) * 90;
                    if (f2) s += ((int)((t * f2) % rate) < (int)(rate / 2) ? 1 : -1) * 50;
                }
                s *= env;
            }
            if (s > 32767) s = 32767; if (s < -32768) s = -32768;
            out[pos++] = (u8)s; out[pos++] = (u8)((u32)s >> 8);
        }
    }
    {
        u32 data = samples * 2, riff = 36 + data;
        out[4] = (u8)riff; out[5] = (u8)(riff >> 8); out[6] = (u8)(riff >> 16); out[7] = (u8)(riff >> 24);
        out[40] = (u8)data; out[41] = (u8)(data >> 8); out[42] = (u8)(data >> 16); out[43] = (u8)(data >> 24);
    }
    *n = pos; return 1;
}

static void wr32be(u8 *p, u32 v) { p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v; }
static int png_chunk(u8 *out, u32 cap, u32 *n, const char *typ, const u8 *data, u32 len) {
    u32 crc;
    if (*n + 12 + len > cap) return 0;
    wr32be(out + *n, len); gv_copy(out + *n + 4, typ, 4);
    if (len) gv_copy(out + *n + 8, data, len);
    crc = gv3_crc32_masm(out + *n + 4, 4 + len);
    wr32be(out + *n + 8 + len, crc);
    *n += 12 + len; return 1;
}
int gv3_png_encode(const u8 *rgb, u32 w, u32 h, u8 *out, u32 cap, u32 *n) {
    u8 ihdr[13], *raw, *z; u32 raw_n, z_n = 0, y, x, pos = 0, left, take, ad;
    if (!w || !h || w * h * 3 > (1u << 20) || cap < 64) return 0;
    raw_n = h * (1 + w * 3);
    raw = (u8 *)gv_alloc(raw_n); z = (u8 *)gv_alloc(raw_n + 64 + (raw_n / 65535 + 1) * 5);
    if (!raw || !z) { gv_free(raw); gv_free(z); return 0; }
    for (y = 0; y < h; y++) {
        raw[y * (1 + w * 3)] = 0;
        for (x = 0; x < w * 3; x++) raw[y * (1 + w * 3) + 1 + x] = rgb[y * w * 3 + x];
    }
    z[z_n++] = 0x78; z[z_n++] = 0x01;
    left = raw_n; pos = 0;
    while (left) {
        take = left > 65535 ? 65535 : left;
        z[z_n++] = left == take ? 1 : 0;
        z[z_n++] = (u8)take; z[z_n++] = (u8)(take >> 8);
        z[z_n++] = (u8)~take; z[z_n++] = (u8)((~take) >> 8);
        gv_copy(z + z_n, raw + pos, take); z_n += take; pos += take; left -= take;
    }
    ad = adler32(raw, raw_n);
    z[z_n++] = (u8)(ad >> 24); z[z_n++] = (u8)(ad >> 16); z[z_n++] = (u8)(ad >> 8); z[z_n++] = (u8)ad;
    *n = 0;
    out[(*n)++] = 137; out[(*n)++] = 80; out[(*n)++] = 78; out[(*n)++] = 71;
    out[(*n)++] = 13; out[(*n)++] = 10; out[(*n)++] = 26; out[(*n)++] = 10;
    wr32be(ihdr, w); wr32be(ihdr + 4, h); ihdr[8] = 8; ihdr[9] = 2; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
    if (!png_chunk(out, cap, n, "IHDR", ihdr, 13) || !png_chunk(out, cap, n, "IDAT", z, z_n) || !png_chunk(out, cap, n, "IEND", 0, 0)) {
        gv_free(raw); gv_free(z); return 0;
    }
    gv_free(raw); gv_free(z); return 1;
}

int gv3_media_kind(const u8 *in, u32 n) {
    if (!in || n < 2) return GV3_MK_NONE;
    if (n >= 8 && in[0] == 137 && in[1] == 80 && in[2] == 78 && in[3] == 71) return GV3_MK_PNG;
    if (in[0] == 0xFF && in[1] == 0xD8) return GV3_MK_JPEG;
    if (in[0] == 'B' && in[1] == 'M') return GV3_MK_BMP;
    if (in[0] == 'P' && in[1] == '6') return GV3_MK_PPM;
    if (n >= 12 && in[0] == 'R' && in[1] == 'I' && in[2] == 'F' && in[3] == 'F' &&
        in[8] == 'W' && in[9] == 'A' && in[10] == 'V' && in[11] == 'E') return GV3_MK_WAV;
    return GV3_MK_NONE;
}

static int count_unique_rgb(const u8 *rgb, u32 pix, u32 *unique) {
    u32 *tab, i, filled = 0, cap = 65536;
    tab = (u32 *)gv_alloc((u64)cap * 4u);
    if (!tab) return 0;
    gv_zero(tab, (u64)cap * 4u);
    for (i = 0; i < pix; i++) {
        u32 c = ((u32)rgb[i * 3] << 16) | ((u32)rgb[i * 3 + 1] << 8) | rgb[i * 3 + 2];
        u32 slot = (c * 2654435761u) & (cap - 1), probes = 0;
        while (tab[slot] && tab[slot] != c + 1u && probes < cap) { slot = (slot + 1u) & (cap - 1u); probes++; }
        if (!tab[slot]) {
            tab[slot] = c + 1u; filled++;
            if (filled == cap) break;
        }
    }
    gv_free(tab);
    *unique = filled;
    return 1;
}

int gv3_image_stats(const u8 *rgb, u32 w, u32 h, Gv3MediaSem *sem) {
    u32 i, pix, edges = 0, miny = 255, maxy = 0;
    u64 sr = 0, sg = 0, sb = 0, sy = 0;
    if (!rgb || !sem || !rgb_fit(w, h, 0xFFFFFFFFu)) return 0;
    pix = w * h;
    for (i = 0; i < pix; i++) {
        u32 r = rgb[i * 3], g = rgb[i * 3 + 1], b = rgb[i * 3 + 2], y = luma8(r, g, b);
        u32 x = i % w, row = i / w;
        sr += r; sg += g; sb += b; sy += y;
        if (y < miny) miny = y;
        if (y > maxy) maxy = y;
        if (x + 1 < w) {
            u32 y2 = luma8(rgb[(i + 1) * 3], rgb[(i + 1) * 3 + 1], rgb[(i + 1) * 3 + 2]);
            if ((y > y2 ? y - y2 : y2 - y) > 24) edges++;
        }
        if (row + 1 < h) {
            u32 y2 = luma8(rgb[(i + w) * 3], rgb[(i + w) * 3 + 1], rgb[(i + w) * 3 + 2]);
            if ((y > y2 ? y - y2 : y2 - y) > 24) edges++;
        }
    }
    sem->width = w; sem->height = h; sem->samples = pix;
    sem->mean_r = (u32)(sr / pix); sem->mean_g = (u32)(sg / pix); sem->mean_b = (u32)(sb / pix);
    sem->min_luma = miny; sem->max_luma = maxy; sem->mean_luma = (u32)(sy / pix);
    if (!count_unique_rgb(rgb, pix, &sem->unique)) return 0;
    sem->edges = edges;
    return 1;
}

static void sem_hash(const u8 *in, u32 n, Gv3MediaSem *sem) {
    gv_sha(in, n, sem->sha256);
}

int gv3_image_interpret_rgb(const u8 *rgb, u32 w, u32 h, Gv3MediaSem *sem) {
    u32 objects = 0, nbytes;
    if (!rgb || !sem || !rgb_fit(w, h, 0xFFFFFFFFu)) return 0;
    nbytes = w * h * 3u;
    gv_zero(sem, sizeof *sem);
    if (!gv3_image_stats(rgb, w, h, sem)) return 0;
    if (!gv3_vision_objects_rgb(rgb, w, h, &objects)) return 0;
    sem->kind = GV3_MK_RGB; sem->objects = objects; sem->measured = 1;
    sem_hash(rgb, nbytes, sem);
    return 1;
}

int gv3_wav_stats(const u8 *in, u32 n, Gv3MediaSem *sem) {
    const u8 *pcm; u32 pcm_n, ch, rate, bits, dur = 0, rms = 0, peak = 0, samples = 0, zc = 0, mean_abs = 0;
    if (!sem || !wav_view(in, n, &pcm, &pcm_n, &ch, &rate, &bits)) return 0;
    if (!gv3_pcm_measure(pcm, pcm_n, rate, ch, bits, &dur, &rms, &peak, &samples, &zc, &mean_abs)) return 0;
    gv_zero(sem, sizeof *sem);
    sem->kind = GV3_MK_WAV; sem->rate = rate; sem->channels = ch; sem->bits = bits;
    sem->samples = samples; sem->duration_ms = dur; sem->rms = rms; sem->peak = peak;
    sem->zc = zc; sem->mean_abs = mean_abs; sem->measured = 1;
    sem_hash(in, n, sem);
    return 1;
}

int gv3_pcm_stats(const u8 *pcm, u32 nbytes, u32 rate, u32 channels, u32 bits, Gv3MediaSem *sem) {
    u32 dur = 0, rms = 0, peak = 0, samples = 0, zc = 0, mean_abs = 0;
    if (!sem || !gv3_pcm_measure(pcm, nbytes, rate, channels, bits, &dur, &rms, &peak, &samples, &zc, &mean_abs)) return 0;
    gv_zero(sem, sizeof *sem);
    sem->kind = GV3_MK_PCM; sem->rate = rate; sem->channels = channels; sem->bits = bits;
    sem->samples = samples; sem->duration_ms = dur; sem->rms = rms; sem->peak = peak;
    sem->zc = zc; sem->mean_abs = mean_abs; sem->measured = 1;
    sem_hash(pcm, nbytes, sem);
    return 1;
}

int gv3_media_interpret(const u8 *in, u32 n, Gv3MediaSem *sem) {
    u32 kind, w = 0, h = 0;
    u8 *rgb;
    Gv3MediaSem tmp;
    if (!in || !n || !sem) return 0;
    kind = (u32)gv3_media_kind(in, n);
    if (kind == GV3_MK_WAV) return gv3_wav_stats(in, n, sem);
    if (kind != GV3_MK_PNG && kind != GV3_MK_JPEG && kind != GV3_MK_BMP && kind != GV3_MK_PPM) return 0;
    rgb = (u8 *)gv_alloc(16u << 20);
    if (!rgb) return 0;
    if (!gv3_image_decode(in, n, rgb, 16u << 20, &w, &h) || !rgb_fit(w, h, 16u << 20)) { gv_free(rgb); return 0; }
    if (!gv3_image_interpret_rgb(rgb, w, h, &tmp)) { gv_free(rgb); return 0; }
    gv_free(rgb);
    *sem = tmp;
    sem->kind = kind; sem->measured = 1;
    sem_hash(in, n, sem);
    return 1;
}
