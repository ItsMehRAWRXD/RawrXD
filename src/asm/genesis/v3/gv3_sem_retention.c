/* Persist and restore a verified principle. Store rules, not programs. */
#include "gv3_gsr_priv.h"

#define GSR_MAGIC0 'G'
#define GSR_MAGIC1 'S'
#define GSR_MAGIC2 'R'
#define GSR_MAGIC3 '1'

static int putb(u8 *buf, u32 cap, u32 *n, const void *p, u32 k) {
    if (!buf || !n || !p) return 0;
    if (*n + k > cap) return 0;
    gsr_cpyb(buf + *n, p, k);
    *n += k;
    return 1;
}
static int getb(const u8 *buf, u32 cap, u32 *n, void *p, u32 k) {
    if (!buf || !n || !p) return 0;
    if (*n + k > cap) return 0;
    gsr_cpyb(p, buf + *n, k);
    *n += k;
    return 1;
}

int gv3_gsr_retain_buf(const GsrRule *r, u8 *buf, u32 cap, u32 *n) {
    GsrPath path;
    u32 crc, body, i;
    u8 mag[4];
    if (!r || !buf || !n || cap < 32) return GSR_INVALID;
    if (gsr_need() != GSR_OK) return GSR_INVALID;
    if (gv3_gsr_constraint_check(r) != GSR_OK) return GSR_ABSTAIN;
    *n = 0;
    mag[0] = GSR_MAGIC0; mag[1] = GSR_MAGIC1; mag[2] = GSR_MAGIC2; mag[3] = GSR_MAGIC3;
    if (!putb(buf, cap, n, mag, 4)) return GSR_CAPACITY;
    if (!putb(buf, cap, n, &r->id, 4)) return GSR_CAPACITY;
    if (!putb(buf, cap, n, &r->kind, 4)) return GSR_CAPACITY;
    if (!putb(buf, cap, n, r->name, GSR_NAME)) return GSR_CAPACITY;
    if (!putb(buf, cap, n, r->canon, GSR_CANON)) return GSR_CAPACITY;
    if (gv3_gsr_expand(r->id, &path) == GSR_OK) {
        if (!putb(buf, cap, n, &path.n, 4)) return GSR_CAPACITY;
        for (i = 0; i < path.n; i++) if (!putb(buf, cap, n, &path.step[i], 4)) return GSR_CAPACITY;
    } else {
        u32 z = 0;
        if (!putb(buf, cap, n, &z, 4)) return GSR_CAPACITY;
    }
    body = *n;
    crc = gsr_crc32(buf, body);
    if (!putb(buf, cap, n, &crc, 4)) return GSR_CAPACITY;
    return GSR_OK;
}

int gv3_gsr_restore_buf(const u8 *buf, u32 n, GsrRule *out) {
    u32 i = 0, id = 0, kind = 0, pn = 0, crc = 0, got, step, k;
    u8 mag[4];
    char name[GSR_NAME], canon[GSR_CANON];
    GsrRule live;
    GsrPath path;
    if (!buf || !out || n < 16) return GSR_INVALID;
    if (gsr_need() != GSR_OK) return GSR_INVALID;
    if (!getb(buf, n, &i, mag, 4)) return GSR_INVALID;
    if (mag[0] != GSR_MAGIC0 || mag[1] != GSR_MAGIC1 || mag[2] != GSR_MAGIC2 || mag[3] != GSR_MAGIC3)
        return GSR_INVALID;
    if (!getb(buf, n, &i, &id, 4) || !getb(buf, n, &i, &kind, 4)) return GSR_INVALID;
    if (!getb(buf, n, &i, name, GSR_NAME) || !getb(buf, n, &i, canon, GSR_CANON)) return GSR_INVALID;
    if (!getb(buf, n, &i, &pn, 4)) return GSR_INVALID;
    if (pn > GSR_STEP_MAX) return GSR_CAPACITY;
    for (k = 0; k < pn; k++) if (!getb(buf, n, &i, &step, 4)) return GSR_INVALID;
    if (i + 4 != n) return GSR_INVALID;
    if (!getb(buf, n, &i, &crc, 4)) return GSR_INVALID;
    got = gsr_crc32(buf, n - 4);
    if (got != crc) return GSR_CONFLICT;
    if (gv3_gsr_lookup_id(id, &live) != GSR_OK) return GSR_ABSTAIN;
    if (!gsr_eq(live.canon, canon) || !gsr_eq(live.name, name) || live.kind != kind)
        return GSR_CONFLICT;
    if (pn) {
        if (gv3_gsr_expand(id, &path) != GSR_OK || path.n != pn) return GSR_CONFLICT;
        i = 4 + 4 + 4 + GSR_NAME + GSR_CANON + 4;
        for (k = 0; k < pn; k++) {
            if (!getb(buf, n, &i, &step, 4) || path.step[k] != step) return GSR_CONFLICT;
        }
    }
    *out = live;
    if (id == GSR_P_SUM_COLL) gsr.verified_sum = 1;
    return GSR_OK;
}

int gv3_gsr_retain_file(const wchar_t *path, const GsrRule *r) {
    u8 buf[GSR_RETAIN_MAX];
    u32 n = 0;
    HANDLE h;
    DWORD w = 0;
    int rc;
    if (!path || !r) return GSR_INVALID;
    rc = gv3_gsr_retain_buf(r, buf, GSR_RETAIN_MAX, &n);
    if (rc != GSR_OK) return rc;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return GSR_INVALID;
    if (!WriteFile(h, buf, n, &w, 0) || w != n) { CloseHandle(h); return GSR_INVALID; }
    CloseHandle(h);
    return GSR_OK;
}

int gv3_gsr_restore_file(const wchar_t *path, GsrRule *out) {
    u8 buf[GSR_RETAIN_MAX];
    HANDLE h;
    DWORD got = 0;
    LARGE_INTEGER sz;
    if (!path || !out) return GSR_INVALID;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return GSR_INVALID;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > GSR_RETAIN_MAX) {
        CloseHandle(h); return GSR_INVALID;
    }
    if (!ReadFile(h, buf, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart) {
        CloseHandle(h); return GSR_INVALID;
    }
    CloseHandle(h);
    return gv3_gsr_restore_buf(buf, got, out);
}
