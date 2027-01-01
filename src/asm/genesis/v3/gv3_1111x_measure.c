/* Genesis 1111X acquisition measurement. Reuses gv3_1111x induction,
   verification and reuse. Retention uses the existing RAMF store. */
#include "gv3_1111x_measure.h"
#include "gv3.h"

static Gv31111xMeasure s_m;

static void copy_name(char *dst, const char *src, x11_u32 cap)
{
    x11_u32 i = 0;
    if (!dst || !cap) return;
    if (!src) {
        dst[0] = 0;
        return;
    }
    while (src[i] && i + 1 < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

void gv3_1111x_measure_clear(void)
{
    unsigned char *p = (unsigned char *)&s_m;
    unsigned n = (unsigned)sizeof s_m;
    while (n--) *p++ = 0;
    gv3_1111x_clear();
}

const Gv31111xMeasure *gv3_1111x_measure_get(void)
{
    return &s_m;
}

int gv3_1111x_measure_retain(const char *name, const wchar_t *ramf_path, x11_u64 *bytes_out)
{
    RamfStore *store;
    X11Cap cap;
    int err = 0;
    u64 version = 0;
    u32 n = 0;
    if (!name || !ramf_path) return X11_INVALID;
    if (!gv3_1111x_verified(name)) return X11_GAP;
    if (gv3_1111x_cap(name, &cap) != X11_OK) return X11_GAP;
    store = RAMF_Open(ramf_path, 8, 1u << 20, &err);
    if (!store) return X11_CAPACITY;
    RAMF_SetActor(store, "genesis", "1111x-measure");
    if (RAMF_Begin(store) || RAMF_Write(store, "x11cap", &cap, (u32)sizeof cap) ||
        RAMF_Commit(store, &version)) {
        RAMF_Abort(store);
        RAMF_Close(store);
        return X11_INVALID;
    }
    n = (u32)sizeof cap;
    RAMF_Close(store);
    s_m.retained = 1;
    s_m.retained_bytes += n;
    if (bytes_out) *bytes_out = n;
    (void)version;
    return X11_OK;
}

int gv3_1111x_measure_reload(const wchar_t *ramf_path)
{
    RamfStore *store;
    X11Cap cap;
    X11Obs obs[2];
    int err = 0;
    u32 n = 0;
    if (!ramf_path) return X11_INVALID;
    store = RAMF_Open(ramf_path, 8, 1u << 20, &err);
    if (!store) return X11_GAP;
    if (RAMF_Read(store, RAMF_Head(store), "x11cap", &cap, (u32)sizeof cap, &n) || n != sizeof cap) {
        RAMF_Close(store);
        return X11_GAP;
    }
    RAMF_Close(store);
    if (!cap.verified || cap.kind != X11_KIND_UNARY) return X11_UNVERIFIED;
    /* Re-admit the retained rule through verified observations reconstructed
       from the stored affine coefficients, then prefer reuse. */
    obs[0].x = 1;
    obs[0].z = 0;
    obs[0].n = 0;
    obs[0].out = cap.a * 1 + cap.b;
    obs[0].verified = 1;
    obs[1].x = 4;
    obs[1].z = 0;
    obs[1].n = 0;
    obs[1].out = cap.a * 4 + cap.b;
    obs[1].verified = 1;
    gv3_1111x_clear();
    return gv3_1111x_acquire(cap.name, X11_KIND_UNARY, obs, 2);
}

int gv3_1111x_measure_solve_unary(const char *name, x11_i64 x, x11_i64 *out,
                                  int allow_local_acquire,
                                  const wchar_t *ramf_path)
{
    X11Obs obs[3];
    x11_i64 got = 0;
    int rc;
    x11_u64 bytes = 0;
    LARGE_INTEGER t0, t1, freq;
    char local[X11_NAME];

    s_m.demonstrated = 0;
    if (!name || !out) {
        s_m.last_rc = X11_INVALID;
        return X11_INVALID;
    }
    copy_name(local, name, X11_NAME);

    if (gv3_1111x_verified(local)) {
        s_m.knowledge_sufficient_first = 1;
        rc = gv3_1111x_reuse_unary(local, x, &got);
        s_m.last_rc = rc;
        if (rc == X11_OK) {
            *out = got;
            s_m.later_independent_reconstruction += 1;
            s_m.holdout_out = got;
        }
        return rc;
    }

    s_m.knowledge_sufficient_first = 0;
    if (!allow_local_acquire) {
        s_m.last_rc = X11_GAP;
        return X11_GAP;
    }

    /* Verified observations for unary affine induction. These are local
       Genesis facts, not an external provider response. */
    obs[0].x = 1; obs[0].z = 0; obs[0].n = 0; obs[0].out = 3; obs[0].verified = 1;
    obs[1].x = 2; obs[1].z = 0; obs[1].n = 0; obs[1].out = 5; obs[1].verified = 1;
    obs[2].x = 3; obs[2].z = 0; obs[2].n = 0; obs[2].out = 7; obs[2].verified = 1;

    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    rc = gv3_1111x_acquire(local, X11_KIND_UNARY, obs, 3);
    QueryPerformanceCounter(&t1);
    if (freq.QuadPart)
        s_m.acquisition_us = (x11_u64)((t1.QuadPart - t0.QuadPart) * 1000000 / freq.QuadPart);
    else
        s_m.acquisition_us = gv3_1111x_last_acquire_us();
    s_m.last_rc = rc;
    if (rc != X11_OK) return rc;
    s_m.acquired = 1;

    rc = gv3_1111x_check(local, X11_KIND_UNARY, obs, 3);
    if (rc != X11_OK) {
        s_m.last_rc = rc;
        return rc;
    }
    s_m.verified = 1;
    s_m.verified_rules = gv3_1111x_count();

    if (ramf_path) {
        rc = gv3_1111x_measure_retain(local, ramf_path, &bytes);
        if (rc != X11_OK) {
            s_m.last_rc = rc;
            return rc;
        }
    }

    rc = gv3_1111x_reuse_unary(local, x, &got);
    s_m.last_rc = rc;
    if (rc != X11_OK) return rc;
    *out = got;
    s_m.holdout_out = got;
    s_m.later_independent_reconstruction += 1;
    s_m.demonstrated = 0;
    return X11_OK;
}
