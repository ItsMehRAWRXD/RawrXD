/* SHA-256 and the integrity checks for GEPI epistemic containers. */
#include "gv3.h"

static const u32 K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
static const u32 H0[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void block(GvSha *s, const u8 *p) {
    u32 w[64], v[8], i;
    for (i = 0; i < 16; i++) w[i] = (u32)p[i * 4] << 24 | (u32)p[i * 4 + 1] << 16 | (u32)p[i * 4 + 2] << 8 | p[i * 4 + 3];
    for (; i < 64; i++)
        w[i] = w[i - 16] + w[i - 7] + (ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
               (ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10));
    for (i = 0; i < 8; i++) v[i] = s->h[i];
    for (i = 0; i < 64; i++) {
        u32 t1 = v[7] + (ROR(v[4], 6) ^ ROR(v[4], 11) ^ ROR(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
        u32 t2 = (ROR(v[0], 2) ^ ROR(v[0], 13) ^ ROR(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) s->h[i] += v[i];
}

void gv_sha_init(GvSha *s) { int i; for (i = 0; i < 8; i++) s->h[i] = H0[i]; s->total = 0; }

void gv_sha_add(GvSha *s, const void *data, u64 n) {
    const u8 *p = (const u8 *)data; u32 used = (u32)(s->total & 63);
    s->total += n;
    while (n) {
        if (!used && n >= 64) { block(s, p); p += 64; n -= 64; continue; }
        s->b[used++] = *p++; n--;
        if (used == 64) { block(s, s->b); used = 0; }
    }
}

void gv_sha_end(GvSha *s, u8 *out) {
    u64 bits = s->total * 8; u8 c = 0x80, t[8]; int i;
    gv_sha_add(s, &c, 1);
    c = 0;
    while ((s->total & 63) != 56) gv_sha_add(s, &c, 1);
    for (i = 0; i < 8; i++) t[i] = (u8)(bits >> (56 - 8 * i));
    gv_sha_add(s, t, 8);
    for (i = 0; i < 32; i++) out[i] = (u8)(s->h[i / 4] >> (24 - 8 * (i % 4)));
}

void gv_sha(const void *data, u64 n, u8 *out) { GvSha s; gv_sha_init(&s); gv_sha_add(&s, data, n); gv_sha_end(&s, out); }

int gv_same(const void *a, const void *b, u64 n) {
    const u8 *x = (const u8 *)a, *y = (const u8 *)b;
    while (n--) if (*x++ != *y++) return 0;
    return 1;
}

void gv_puthex(const u8 *p, u32 n) {
    static const char d[] = "0123456789abcdef";
    while (n--) { char t[2]; t[0] = d[*p >> 4]; t[1] = d[*p & 15]; gv_putn(t, 2); p++; }
}

/* ---- GEPI ---- */
typedef struct {
    u32 magic; unsigned short version, header; u32 sections, flags;
    u64 generation, total, dir, payload;
    u8 body[32], whole[32], reserved[16];
} EpiHdr;
typedef struct { u32 id, flags; u64 off, len; u32 count, stride; u64 r0, r1; } EpiSec;
#define EPI_PAYLOAD 0x140

static void whole(const u8 *img, u64 n, u8 *out) {
    static const u8 zero[32];
    GvSha s; gv_sha_init(&s);
    gv_sha_add(&s, img, 0x50); gv_sha_add(&s, zero, 32); gv_sha_add(&s, img + 0x70, n - 0x70);
    gv_sha_end(&s, out);
}

/* Called by GenesisEpistemicBuild before it fills the header. */
void Gv3_EpiClear(void *img) { memset(img, 0, EPI_PAYLOAD); }

/* Called by GenesisEpistemicBuild once the image is complete. */
void Gv3_EpiSeal(void *img) {
    EpiHdr *h = (EpiHdr *)img;
    gv_sha((u8 *)img + EPI_PAYLOAD, h->total - EPI_PAYLOAD, h->body);
    whole((u8 *)img, h->total, h->whole);
}

/* Called by GenesisEpistemicValidate after the header checks. 0 = valid. */
int Gv3_EpiCheck(const void *img) {
    const EpiHdr *h = (const EpiHdr *)img; const EpiSec *s = (const EpiSec *)((const u8 *)img + 0x80);
    u64 off = EPI_PAYLOAD; u8 d[32]; u32 i;
    if (h->total < EPI_PAYLOAD) return 3;
    for (i = 0; i < 4; i++) {
        if (s[i].id != i + 1 || s[i].stride != 64 || s[i].off != off || s[i].len != (u64)s[i].count * 64) return 3;
        off += s[i].len;
        if (off > h->total) return 3;
    }
    if (off != h->total) return 3;
    gv_sha((const u8 *)img + EPI_PAYLOAD, h->total - EPI_PAYLOAD, d);
    if (!gv_same(d, h->body, 32)) return 3;
    whole((const u8 *)img, h->total, d);
    return gv_same(d, h->whole, 32) ? 0 : 3;
}
