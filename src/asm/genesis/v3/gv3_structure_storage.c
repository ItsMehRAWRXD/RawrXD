/* Compact binary serialization for structural observations. Kernel32 only. */
#include "gv3_structure_ext.h"

typedef struct { u8 *data; u64 capacity, position; int failed; } GSC_Writer;
typedef struct { const u8 *data; u64 size, position; int failed; } GSC_Reader;

static void gsc_put8(GSC_Writer *w, u32 v) {
    if (w->failed || w->position >= w->capacity) { w->failed = 1; return; }
    if (w->data) w->data[w->position] = (u8)v;
    ++w->position;
}
static u32 gsc_get8(GSC_Reader *r) {
    if (r->failed || r->position >= r->size) { r->failed = 1; return 0; }
    return r->data[r->position++];
}
static void gsc_put32(GSC_Writer *w, u32 v) { u32 i; for (i = 0; i < 4; ++i) gsc_put8(w, v >> (i * 8)); }
static u32 gsc_get32(GSC_Reader *r) { u32 i, v = 0; for (i = 0; i < 4; ++i) v |= gsc_get8(r) << (i * 8); return v; }
static void gsc_putvar(GSC_Writer *w, u64 v) {
    while (v >= 128) { gsc_put8(w, (u32)(v & 127) | 128); v >>= 7; }
    gsc_put8(w, (u32)v);
}
static u64 gsc_getvar(GSC_Reader *r) {
    u64 v = 0; u32 i, b;
    for (i = 0; i < 10; ++i) {
        b = gsc_get8(r);
        if (r->failed) return 0;
        if (i == 9 && b > 1) { r->failed = 1; return 0; }
        v |= (u64)(b & 127) << (i * 7);
        if (!(b & 128)) { if (i && !(b & 127)) r->failed = 1; return v; }
    }
    r->failed = 1; return 0;
}
static u64 gsc_zigzag(i64 v) {
    if (v >= 0) return (u64)v << 1;
    return ((u64)0 - (u64)v - 1) * 2 + 1;
}
static i64 gsc_unzigzag(u64 v) {
    if (!(v & 1)) return (i64)(v >> 1);
    return -(i64)(v >> 1) - 1;
}
static void gsc_putint(GSC_Writer *w, i64 v) { gsc_putvar(w, gsc_zigzag(v)); }
static i64 gsc_getint(GSC_Reader *r) { return gsc_unzigzag(gsc_getvar(r)); }
static u32 gsc_crc32(const u8 *data, u64 size) {
    u32 crc = 0xFFFFFFFFu, j; u64 i;
    for (i = 0; i < size; ++i) {
        crc ^= data[i];
        for (j = 0; j < 8; ++j) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}
static void gsc_header(GSC_Writer *w, u32 mode, u32 variables, u32 observations) {
    gsc_put8(w, 'G'); gsc_put8(w, 'S'); gsc_put8(w, 'C'); gsc_put8(w, '1');
    gsc_putvar(w, GSC_VERSION); gsc_putvar(w, mode); gsc_putvar(w, variables); gsc_putvar(w, observations);
}
static int gsc_mark(const GS_Kernel *g, int id, u8 *seen, u32 depth) {
    const GS_Node *n;
    if (id < 0 || (u32)id >= g->nodes || depth > GS_MAX_DEPTH) return 0;
    if (seen[id]) return 1;
    n = &g->node[id];
    if (n->op > GS_SELECT) return 0;
    if (n->op == GS_CONST || n->op == GS_VAR) { seen[id] = 1; return 1; }
    if (n->a < 0 || n->a >= id) return 0;
    if (!gsc_mark(g, n->a, seen, depth + 1)) return 0;
    if (!gs_unary(n->op)) {
        if (n->b < 0 || n->b >= id) return 0;
        if (!gsc_mark(g, n->b, seen, depth + 1)) return 0;
    }
    if (n->op == GS_SELECT) {
        if (n->c < 0 || n->c >= id) return 0;
        if (!gsc_mark(g, n->c, seen, depth + 1)) return 0;
    }
    seen[id] = 1;
    return 1;
}
static u32 gsc_compact_map(const GS_Kernel *g, int root, int *map) {
    u8 seen[GS_MAX_NODES]; u32 i, count = 0;
    for (i = 0; i < GS_MAX_NODES; ++i) { seen[i] = 0; map[i] = -1; }
    if (!gsc_mark(g, root, seen, 0)) return 0;
    for (i = 0; i < g->nodes; ++i) if (seen[i]) map[i] = (int)count++;
    return count;
}
static int gsc_write_model(GSC_Writer *w, const GS_Kernel *g, int root, u32 *node_count) {
    int map[GS_MAX_NODES]; u32 count, i; const GS_Node *n;
    count = gsc_compact_map(g, root, map);
    if (!count) return GS_INVALID;
    gsc_putvar(w, count); gsc_putvar(w, (u32)map[root]);
    for (i = 0; i < g->nodes; ++i) {
        if (map[i] < 0) continue;
        n = &g->node[i];
        gsc_put8(w, n->op);
        if (n->op == GS_CONST) { gsc_putint(w, n->value); continue; }
        if (n->op == GS_VAR) { gsc_putvar(w, (u64)n->value); continue; }
        gsc_putvar(w, (u32)map[n->a]);
        if (!gs_unary(n->op)) gsc_putvar(w, (u32)map[n->b]);
        if (n->op == GS_SELECT) gsc_putvar(w, (u32)map[n->c]);
    }
    *node_count = count;
    return w->failed ? GS_CAPACITY : GS_OK;
}
static int gsc_write_raw(GSC_Writer *w, const GS_Kernel *g) {
    u32 i, j;
    gsc_header(w, GSC_RAW, g->variables, g->observations);
    for (i = 0; i < g->observations; ++i) {
        for (j = 0; j < g->variables; ++j) gsc_putint(w, g->obs[i].x[j]);
        gsc_putint(w, g->obs[i].y);
        gsc_put8(w, g->obs[i].holdout != 0);
    }
    return w->failed ? GS_CAPACITY : GS_OK;
}
static int gsc_regular_domain(const GS_Kernel *g, i64 *first, i64 *stride) {
    GS_Value d, x; u32 i;
    if (g->variables != 1 || g->observations < 2) return 0;
    *first = g->obs[0].x[0];
    d.value = g->obs[1].x[0] - g->obs[0].x[0];
    if ((g->obs[1].x[0] > 0 && g->obs[0].x[0] < GS_LO + g->obs[1].x[0]) ||
        (g->obs[1].x[0] < 0 && g->obs[0].x[0] > GS_HI + g->obs[1].x[0])) return 0;
    d.valid = 1;
    if (!d.value) return 0;
    *stride = d.value; x.value = *first; x.valid = 1;
    for (i = 0; i < g->observations; ++i) {
        if (x.value != g->obs[i].x[0]) return 0;
        if (i + 1 < g->observations) {
            if (*stride > 0 && x.value > GS_HI - *stride) return 0;
            if (*stride < 0 && x.value < GS_LO - *stride) return 0;
            x.value += *stride;
        }
    }
    return 1;
}
static int gsc_write_observation_domain(GSC_Writer *w, const GS_Kernel *g) {
    i64 first = 0, stride = 0; u32 i, j; int regular = gsc_regular_domain(g, &first, &stride);
    gsc_put8(w, regular != 0);
    if (regular) { gsc_putint(w, first); gsc_putint(w, stride); }
    else {
        for (i = 0; i < g->observations; ++i)
            for (j = 0; j < g->variables; ++j) gsc_putint(w, g->obs[i].x[j]);
    }
    for (i = 0; i < g->observations; i += 8) {
        u32 mask = 0;
        for (j = 0; j < 8 && i + j < g->observations; ++j) if (g->obs[i + j].holdout) mask |= 1u << j;
        gsc_put8(w, mask);
    }
    return w->failed ? GS_CAPACITY : GS_OK;
}
static int gsc_write_compressed(GSC_Writer *w, const GS_Kernel *g, int root, GSC_Report *report) {
    GS_Value prediction; u32 i, exceptions = 0, nodes = 0, previous = 0; int rc;
    if (root < 0 || (u32)root >= g->nodes) return GS_UNKNOWN;
    gsc_header(w, GSC_MODEL, g->variables, g->observations);
    rc = gsc_write_model(w, g, root, &nodes);
    if (rc != GS_OK) return rc;
    rc = gsc_write_observation_domain(w, g);
    if (rc != GS_OK) return rc;
    for (i = 0; i < g->observations; ++i) {
        prediction = gsk_eval(g, root, g->obs[i].x, 0);
        if (!prediction.valid || prediction.value != g->obs[i].y) ++exceptions;
    }
    gsc_putvar(w, exceptions);
    for (i = 0; i < g->observations; ++i) {
        prediction = gsk_eval(g, root, g->obs[i].x, 0);
        if (prediction.valid && prediction.value == g->obs[i].y) continue;
        gsc_putvar(w, i - previous); gsc_putint(w, g->obs[i].y); previous = i;
    }
    if (report) { report->nodes = nodes; report->exceptions = exceptions; report->reconstructed = g->observations - exceptions; }
    return w->failed ? GS_CAPACITY : GS_OK;
}
static void gsc_writer_init(GSC_Writer *w, u8 *data, u64 capacity) {
    w->data = data; w->capacity = capacity; w->position = 0; w->failed = 0;
}
static int gsc_valid_kernel(const GS_Kernel *g) {
    u32 i;
    if (!g || !g->variables || g->variables > GS_MAX_VARS || g->observations > GS_MAX_OBS || g->nodes > GS_MAX_NODES) return 0;
    for (i = 0; i < g->observations; ++i) if (g->obs[i].holdout > 1) return 0;
    return 1;
}
static int gsc_choose(const GS_Kernel *g, int *root, u64 *raw_size, u64 *chosen_size) {
    GSC_Writer w; u32 i; int rc;
    gsc_writer_init(&w, 0, GSC_LIMIT);
    rc = gsc_write_raw(&w, g);
    if (rc != GS_OK) return rc;
    *raw_size = w.position + 4; *chosen_size = *raw_size; *root = -1;
    for (i = 0; i < g->nodes; ++i) {
        if (g->node[i].error != 0) continue;
        gsc_writer_init(&w, 0, GSC_LIMIT);
        rc = gsc_write_compressed(&w, g, (int)i, 0);
        if (rc != GS_OK) continue;
        if (w.position + 4 < *chosen_size) { *chosen_size = w.position + 4; *root = (int)i; }
    }
    return GS_OK;
}
int gsc_pack(const GS_Kernel *g, u8 *output, u64 capacity, u64 existing_bytes, u64 *written, GSC_Report *report) {
    GSC_Writer w; u64 raw_size, chosen_size; u32 crc; int root, rc;
    if (!written) return GS_INVALID;
    *written = 0;
    if (!gsc_valid_kernel(g) || !output || !report) return GS_INVALID;
    gv_zero(report, sizeof *report);
    report->observations = g->observations; report->mode = GSC_RAW;
    rc = gsc_choose(g, &root, &raw_size, &chosen_size);
    if (rc != GS_OK) return rc;
    if (existing_bytes > GSC_LIMIT || chosen_size > GSC_LIMIT - existing_bytes) return GS_CAPACITY;
    if (chosen_size > capacity) return GS_CAPACITY;
    gsc_writer_init(&w, output, capacity);
    if (root < 0) rc = gsc_write_raw(&w, g);
    else { rc = gsc_write_compressed(&w, g, root, report); report->mode = GSC_MODEL; }
    if (rc != GS_OK) return rc;
    crc = gsc_crc32(output, w.position);
    gsc_put32(&w, crc);
    if (w.failed || w.position != chosen_size) return GS_INVALID;
    report->raw_bytes = raw_size; report->encoded_bytes = w.position; report->saved_bytes = raw_size - w.position;
    *written = w.position;
    return GS_OK;
}
static int gsc_read_model(GSC_Reader *r, GS_Kernel *g, int *root) {
    int map[GS_MAX_NODES]; u64 count, root_index, v; u32 i, op; int a, b, c, id; i64 value;
    count = gsc_getvar(r); root_index = gsc_getvar(r);
    if (r->failed || !count || count > GS_MAX_NODES || root_index >= count) return GS_INVALID;
    g->nodes = 0; g->constant_count = 0;
    for (i = 0; i < (u32)count; ++i) {
        op = gsc_get8(r); a = b = c = -1; value = 0;
        if (op > GS_SELECT) return GS_INVALID;
        if (op == GS_CONST) value = gsc_getint(r);
        else if (op == GS_VAR) {
            v = gsc_getvar(r); if (v >= g->variables) return GS_INVALID; value = (i64)v;
        } else {
            v = gsc_getvar(r); if (v >= i) return GS_INVALID; a = map[v];
            if (!gs_unary(op)) { v = gsc_getvar(r); if (v >= i) return GS_INVALID; b = map[v]; }
            if (op == GS_SELECT) { v = gsc_getvar(r); if (v >= i) return GS_INVALID; c = map[v]; }
        }
        if (r->failed) return GS_INVALID;
        id = gs_insert(g, op, a, b, c, value);
        if (id < 0) return GS_CAPACITY;
        map[i] = id;
    }
    *root = map[root_index];
    return GS_OK;
}
static int gsc_read_domain(GSC_Reader *r, GS_Kernel *g, u32 count) {
    u32 i, j, regular, mask; i64 stride; GS_Value x;
    regular = gsc_get8(r);
    if (regular > 1) return GS_INVALID;
    if (regular) {
        if (g->variables != 1 || count < 2) return GS_INVALID;
        x.value = gsc_getint(r); x.valid = 1; stride = gsc_getint(r);
        if (!stride) return GS_INVALID;
        for (i = 0; i < count; ++i) {
            g->obs[i].x[0] = x.value;
            if (i + 1 < count) {
                if (stride > 0 && x.value > GS_HI - stride) return GS_OVERFLOW;
                if (stride < 0 && x.value < GS_LO - stride) return GS_OVERFLOW;
                x.value += stride;
            }
        }
    } else {
        for (i = 0; i < count; ++i) for (j = 0; j < g->variables; ++j) g->obs[i].x[j] = gsc_getint(r);
    }
    for (i = 0; i < count; i += 8) {
        mask = gsc_get8(r);
        for (j = 0; j < 8 && i + j < count; ++j) g->obs[i + j].holdout = (mask >> j) & 1;
        if (j < 8 && (mask >> j)) return GS_INVALID;
    }
    return r->failed ? GS_INVALID : GS_OK;
}
static int gsc_read_raw(GSC_Reader *r, GS_Kernel *g, u32 count) {
    u32 i, j;
    for (i = 0; i < count; ++i) {
        for (j = 0; j < g->variables; ++j) g->obs[i].x[j] = gsc_getint(r);
        g->obs[i].y = gsc_getint(r); g->obs[i].holdout = gsc_get8(r);
        if (g->obs[i].holdout > 1) return GS_INVALID;
    }
    g->observations = count;
    return r->failed ? GS_INVALID : GS_OK;
}
static int gsc_read_compressed(GSC_Reader *r, GS_Kernel *g, u32 count) {
    u8 reconstructed[GS_MAX_OBS]; GS_Value prediction; u64 exceptions, delta, index = 0; u32 i; int root, rc;
    rc = gsc_read_model(r, g, &root); if (rc != GS_OK) return rc;
    rc = gsc_read_domain(r, g, count); if (rc != GS_OK) return rc;
    for (i = 0; i < count; ++i) {
        prediction = gsk_eval(g, root, g->obs[i].x, 0);
        reconstructed[i] = (u8)prediction.valid;
        g->obs[i].y = prediction.valid ? prediction.value : 0;
    }
    exceptions = gsc_getvar(r);
    if (exceptions > count) return GS_INVALID;
    for (i = 0; i < (u32)exceptions; ++i) {
        delta = gsc_getvar(r);
        if (i && !delta) return GS_INVALID;
        if (delta > ~(u64)0 - index) return GS_OVERFLOW;
        index += delta;
        if (index >= count) return GS_INVALID;
        g->obs[index].y = gsc_getint(r); reconstructed[index] = 1;
    }
    for (i = 0; i < count; ++i) if (!reconstructed[i]) return GS_INVALID;
    if (r->failed) return GS_INVALID;
    g->observations = count;
    g->best = -1; g->best_error = ~(u64)0; g->best_cost = ~0u; g->verified = 0;
    return GS_OK;
}
int gsc_unpack(const u8 *input, u64 size, GS_Kernel *scratch) {
    GSC_Reader r, footer; u64 version, mode, variables, count; u32 expected, actual, i; i64 k; int rc;
    if (!input || !scratch || size < 12 || size > GSC_LIMIT) return GS_INVALID;
    footer.data = input; footer.size = size; footer.position = size - 4; footer.failed = 0;
    expected = gsc_get32(&footer); actual = gsc_crc32(input, size - 4);
    if (expected != actual) return GS_CONFLICT;
    r.data = input; r.size = size - 4; r.position = 0; r.failed = 0;
    if (gsc_get8(&r) != 'G' || gsc_get8(&r) != 'S' || gsc_get8(&r) != 'C' || gsc_get8(&r) != '1') return GS_INVALID;
    version = gsc_getvar(&r); mode = gsc_getvar(&r); variables = gsc_getvar(&r); count = gsc_getvar(&r);
    if (r.failed || version != GSC_VERSION || mode > GSC_MODEL || !variables || variables > GS_MAX_VARS || count > GS_MAX_OBS) return GS_INVALID;
    rc = gs_initialize(scratch, (u32)variables); if (rc != GS_OK) return rc;
    if (mode == GSC_RAW) rc = gsc_read_raw(&r, scratch, (u32)count);
    else rc = gsc_read_compressed(&r, scratch, (u32)count);
    if (rc != GS_OK) return rc;
    if (r.failed || r.position != r.size) return GS_INVALID;
    scratch->nodes = 0; scratch->constant_count = 0; scratch->beam_count = 0;
    scratch->best = -1; scratch->best_error = ~(u64)0; scratch->best_cost = ~0u;
    scratch->verified = 0; scratch->ambiguous = 0; scratch->exhausted = 0; scratch->evaluations = 0;
    for (i = 0; i < scratch->variables; ++i) gs_insert(scratch, GS_VAR, -1, -1, -1, (i64)i);
    for (k = -4; k <= 4; ++k) gs_const(scratch, k);
    return GS_OK;
}
int gsc_equal(const GS_Kernel *original, const GS_Kernel *restored) {
    u32 i, j;
    if (!original || !restored) return GS_INVALID;
    if (original->variables != restored->variables || original->observations != restored->observations) return GS_CONFLICT;
    for (i = 0; i < original->observations; ++i) {
        for (j = 0; j < original->variables; ++j) if (original->obs[i].x[j] != restored->obs[i].x[j]) return GS_CONFLICT;
        if (original->obs[i].y != restored->obs[i].y) return GS_CONFLICT;
        if (original->obs[i].holdout != restored->obs[i].holdout) return GS_CONFLICT;
    }
    return GS_OK;
}
int gsc_pack_verified(const GS_Kernel *original, GS_Kernel *scratch, u8 *output, u64 capacity, u64 existing_bytes, u64 *written, GSC_Report *report) {
    int rc;
    if (!written) return GS_INVALID;
    *written = 0;
    if (!original || !scratch || original == scratch) return GS_INVALID;
    rc = gsc_pack(original, output, capacity, existing_bytes, written, report);
    if (rc != GS_OK) return rc;
    rc = gsc_unpack(output, *written, scratch);
    if (rc == GS_OK) rc = gsc_equal(original, scratch);
    if (rc != GS_OK) { *written = 0; return rc; }
    return GS_OK;
}
int gsc_budget(const u64 *artifact_sizes, u32 count, u64 *used, u64 *remaining) {
    u64 total = 0; u32 i;
    if (!used || !remaining || (!artifact_sizes && count)) return GS_INVALID;
    *used = 0; *remaining = 0;
    for (i = 0; i < count; ++i) {
        if (artifact_sizes[i] > ~(u64)0 - total) return GS_OVERFLOW;
        total += artifact_sizes[i];
    }
    *used = total;
    if (total > GSC_LIMIT) return GS_CAPACITY;
    *remaining = GSC_LIMIT - total;
    return GS_OK;
}
u32 gsc_savings_basis_points(const GSC_Report *report) {
    u64 saved, raw;
    if (!report || !report->raw_bytes) return 0;
    raw = report->raw_bytes; saved = report->saved_bytes;
    if (saved > raw || saved > ~(u64)0 / 10000) return 0;
    return (u32)((saved * 10000) / raw);
}
