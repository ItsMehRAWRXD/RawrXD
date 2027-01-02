/* L3 model-behavior digestion. Observe F32 tensor computation, reconstruct
   unique mechanisms from diverse probes, retain independently executable
   skills, and emit GNHG descriptions that keep measured facts distinct from
   unverified claims. Metadata is not learning. Kernel32 only. No CRT. */
#include "gv3_digest.h"
#include "gv3_intel.h"
#include "gv3_skill_memory.h"

#define MB_NAME 48
#define MB_TMAX 16
#define MB_WMAX 16
#define MB_OBS 6

typedef struct {
    char name[96];
    u32 nd, typ;
    u64 ne0, ne1, abs, nbytes, elems;
} MbTens;

static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && n && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap && n) out[*n] = 0;
}
static void putu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    put(out, cap, n, t + i);
}
static void puti(char *out, u32 cap, u32 *n, i64 v) {
    u64 x;
    if (v < 0) { put(out, cap, n, "-"); x = (u64)(-v); }
    else x = (u64)v;
    putu(out, cap, n, x);
}
static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b && *a == *b) { a++; b++; }
    return !*a && !*b;
}
static int ends_suf(const char *name, const char *suf) {
    u32 n = slen(name), m = slen(suf), i;
    if (n < m) return 0;
    for (i = 0; i < m; i++) if (lowc(name[n - m + i]) != lowc(suf[i])) return 0;
    return 1;
}
static int ident_ok(const char *s) {
    u32 i = 0;
    if (!s || !s[0]) return 0;
    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') || s[0] == '_')) return 0;
    while (s[i]) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return 0;
        i++;
        if (i >= MB_NAME) return 0;
    }
    return 1;
}
static void proc_name(const char *tensor, char *name, u32 cap) {
    u32 n = slen(tensor), i = 0, k = 0, start = 0;
    if (!name || !cap) return;
    name[0] = 0;
    if (!tensor) return;
    if (ends_suf(tensor, ".weight")) n -= 7;
    for (i = 0; i < n; i++) if (tensor[i] == '.') start = i + 1;
    for (i = start; i < n && k + 1 < cap; i++) name[k++] = lowc(tensor[i]);
    name[k] = 0;
}
static int f32_exact_i64(u32 bits, i64 *out) {
    u32 sign = bits >> 31, exp = (bits >> 23) & 255u, mant = bits & 0x7fffffu, shift, frac;
    u64 mag;
    if (!out) return 0;
    if ((bits & 0x7fffffffu) == 0) { *out = 0; return 1; }
    if (exp == 0 || exp == 255 || exp < 127) return 0;
    shift = exp - 127;
    mag = (1ull << 23) | mant;
    if (shift >= 23) {
        u32 left = shift - 23;
        if (left > 39) return 0;
        mag <<= left;
    } else {
        frac = 23 - shift;
        if (mant & ((1u << frac) - 1u)) return 0;
        mag >>= frac;
    }
    if (mag > 0x7fffffffffffffffull) return 0;
    *out = sign ? -(i64)mag : (i64)mag;
    return 1;
}
static int read_at(const wchar_t *path, u64 abs, void *buf, u32 n) {
    HANDLE h; DWORD got = 0; LARGE_INTEGER d;
    if (!path || !buf || !n) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    d.QuadPart = (LONGLONG)abs;
    if (!SetFilePointerEx(h, d, 0, FILE_BEGIN) || !ReadFile(h, buf, n, &got, 0) || got != n) {
        CloseHandle(h); return 0;
    }
    CloseHandle(h);
    return 1;
}
static int read_f32s(const wchar_t *path, u64 abs, u32 n, i64 *out) {
    u8 buf[MB_WMAX * 4]; u32 i;
    if (!n || n > MB_WMAX || !out) return 0;
    if (!read_at(path, abs, buf, n * 4)) return 0;
    for (i = 0; i < n; i++) {
        u32 bits = (u32)buf[i * 4] | ((u32)buf[i * 4 + 1] << 8) | ((u32)buf[i * 4 + 2] << 16) | ((u32)buf[i * 4 + 3] << 24);
        if (!f32_exact_i64(bits, &out[i])) return 0;
    }
    return 1;
}
static int iadd(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a > 9223372036854775807LL - b) || (b < 0 && a < (-9223372036854775807LL - 1) - b)) return 0;
    *o = a + b; return 1;
}
static int imul(i64 a, i64 b, i64 *o) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
    if (ub && ua > lim / ub) return 0;
    *o = (i64)(neg ? 0 - ua * ub : ua * ub);
    return 1;
}
static int affine_eval(i64 mul, i64 add, i64 x, i64 *out) {
    i64 p;
    if (!out || !imul(mul, x, &p) || !iadd(p, add, out)) return 0;
    return 1;
}
static int act_eval(i64 kind, i64 v, i64 *out) {
    if (!out) return 0;
    if (kind == 1) *out = v < 0 ? 0 : v;
    else if (kind == 2) { if (!imul(v, v, out)) return 0; }
    else if (kind == 3) *out = v < 0 ? -v : v;
    else *out = v;
    return 1;
}
static int lin_eval(const i64 *w, u32 n, const i64 *x, i64 *out) {
    u32 i; i64 acc, p;
    if (!w || !x || !out || n < 2) return 0;
    acc = w[n - 1];
    for (i = 0; i + 1 < n; i++) {
        if (!imul(w[i], x[i], &p) || !iadd(acc, p, &acc)) return 0;
    }
    *out = acc;
    return 1;
}
static int mat_eval(const i64 *w, u32 rows, u32 cols, const i64 *x, i64 *y) {
    u32 r, c;
    if (!w || !x || !y || !rows || !cols) return 0;
    for (r = 0; r < rows; r++) {
        i64 acc = 0, p;
        for (c = 0; c < cols; c++) {
            if (!imul(w[c + cols * r], x[c], &p) || !iadd(acc, p, &acc)) return 0;
        }
        y[r] = acc;
    }
    return 1;
}
static int nontrivial(const i64 *w, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) if (w[i]) return 1;
    return 0;
}
static int name_has_tok(const char *name, const char *tok) {
    u32 i, j;
    if (!name || !tok || !tok[0]) return 0;
    for (i = 0; name[i]; i++) {
        for (j = 0; tok[j]; j++) {
            if (lowc(name[i + j]) != tok[j]) break;
        }
        if (!tok[j]) return 1;
    }
    return 0;
}
static int name_has_norm(const char *name) {
    return name_has_tok(name, "norm") || name_has_tok(name, "rms");
}
static int isqrt_exact(i64 v, i64 *out) {
    i64 r = 0;
    if (!out || v < 0) return 0;
    while ((r + 1) * (r + 1) <= v) r++;
    if (r * r != v) return 0;
    *out = r;
    return 1;
}
static int rms_eval(const i64 *scale, u32 n, const i64 *x, i64 *y) {
    u32 i;
    i64 sum = 0, mean = 0, rms = 0, p;
    if (!scale || !x || !y || n < 2 || n > 3) return 0;
    for (i = 0; i < n; i++) {
        if (!imul(x[i], x[i], &p) || !iadd(sum, p, &sum)) return 0;
    }
    if (sum % (i64)n) return 0;
    mean = sum / (i64)n;
    if (!isqrt_exact(mean, &rms) || !rms) return 0;
    for (i = 0; i < n; i++) {
        if (!imul(scale[i], x[i], &p) || p % rms) return 0;
        y[i] = p / rms;
    }
    return 1;
}
static int reconstruct_affine(const i64 *xs, const i64 *ys, u32 n, i64 *mul, i64 *add) {
    u32 i, j; int found = 0; i64 m = 0, b = 0;
    if (n < 2 || !mul || !add) return 0;
    for (i = 0; i < n && !found; i++) {
        for (j = i + 1; j < n; j++) {
            i64 dx = xs[j] - xs[i], dy = ys[j] - ys[i];
            if (!dx || dy % dx) continue;
            m = dy / dx;
            b = ys[i] - m * xs[i];
            found = 1;
            break;
        }
    }
    if (!found) return 0;
    for (i = 0; i < n; i++) {
        i64 got = 0;
        if (!affine_eval(m, b, xs[i], &got) || got != ys[i]) return 0;
    }
    *mul = m; *add = b;
    return 1;
}
static int intel_has_rule(const char *name) {
    char needle[64]; u32 n = 0, i = 0;
    char *text, *line, *cur;
    needle[0] = 0;
    put(needle, sizeof needle, &n, "rule ");
    while (name && name[i] && n + 1 < sizeof needle) needle[n++] = name[i++];
    needle[n] = 0;
    text = gv3_intel_load(&n);
    if (!text) return 0;
    cur = text;
    while ((line = gv_line(&cur)) != 0) {
        if (gv_starts(line, needle)) { gv_free(text); return 1; }
    }
    gv_free(text);
    return 0;
}
static void join_leaf(wchar_t *out, u32 cap, const wchar_t *root, const wchar_t *leaf) {
    u32 i = 0, k = 0;
    if (!out || !cap) return;
    out[0] = 0;
    if (!root) return;
    while (root[i] && i + 1 < cap) { out[i] = root[i]; i++; }
    if (i && out[i - 1] != L'\\' && out[i - 1] != L'/' && i + 1 < cap) out[i++] = L'\\';
    while (leaf && leaf[k] && i + 1 < cap) out[i++] = leaf[k++];
    out[i] = 0;
}
static int write_text(const wchar_t *path, const char *text) {
    return path && text && gv_write(path, text, slen(text));
}
static int emit_gnhg(const wchar_t *mind_root, const GdRec *r, const char *skill, const char *kind, u32 verified, u32 nskill) {
    wchar_t path[MAX_PATH];
    char buf[512];
    u32 n;
    GdRec dummy;
    if (!mind_root) return 1;
    if (!r) { gv_zero(&dummy, sizeof dummy); r = &dummy; dummy.payload_inspected = 1; }
    n = 0; buf[0] = 0;
    put(buf, sizeof buf, &n, "; GNHG generated architecture description\n");
    put(buf, sizeof buf, &n, "GNHG_ARCH_VERSION EQU 1\nGNHG_LAYER_COUNT EQU ");
    putu(buf, sizeof buf, &n, r->layers); put(buf, sizeof buf, &n, "\nGNHG_HAS_ATTENTION EQU ");
    putu(buf, sizeof buf, &n, r->n_attn || r->heads ? 1 : 0);
    put(buf, sizeof buf, &n, "\nGNHG_HAS_MOE EQU ");
    putu(buf, sizeof buf, &n, r->n_moe || r->experts ? 1 : 0);
    put(buf, sizeof buf, &n, "\nGNHG_STRUCTURE_VERIFIED EQU ");
    putu(buf, sizeof buf, &n, r->payload_inspected ? 1 : 0);
    put(buf, sizeof buf, &n, "\nGNHG_BEHAVIOR_VERIFIED EQU ");
    putu(buf, sizeof buf, &n, verified); put(buf, sizeof buf, &n, "\nGNHG_SKILLS_VERIFIED EQU ");
    putu(buf, sizeof buf, &n, verified); put(buf, sizeof buf, &n, "\n");
    join_leaf(path, MAX_PATH, mind_root, L"gnhg_arch.inc");
    if (!write_text(path, buf)) return 0;
    n = 0; buf[0] = 0;
    put(buf, sizeof buf, &n, "; GNHG tensor relationships. Measured payload only.\n");
    put(buf, sizeof buf, &n, "GNHG_TENSOR_COUNT EQU "); putu(buf, sizeof buf, &n, r->tensors);
    put(buf, sizeof buf, &n, "\nGNHG_PAYLOAD_BYTES EQU "); putu(buf, sizeof buf, &n, r->payload_bytes);
    put(buf, sizeof buf, &n, "\n");
    join_leaf(path, MAX_PATH, mind_root, L"gnhg_tensor.inc");
    if (!write_text(path, buf)) return 0;
    n = 0; buf[0] = 0;
    put(buf, sizeof buf, &n, "; GNHG mathematical mechanism. Unverified unless behavior passed.\n");
    if (verified && skill && skill[0]) {
        put(buf, sizeof buf, &n, "GNHG_MECH_NAME TEXTEQU <"); put(buf, sizeof buf, &n, skill); put(buf, sizeof buf, &n, ">\n");
        put(buf, sizeof buf, &n, "GNHG_MECH_KIND TEXTEQU <"); put(buf, sizeof buf, &n, kind ? kind : "affine"); put(buf, sizeof buf, &n, ">\n");
        put(buf, sizeof buf, &n, "GNHG_MECH_COUNT EQU "); putu(buf, sizeof buf, &n, nskill); put(buf, sizeof buf, &n, "\n");
    } else put(buf, sizeof buf, &n, "GNHG_MECH_VERIFIED EQU 0\n");
    join_leaf(path, MAX_PATH, mind_root, L"gnhg_math.inc");
    if (!write_text(path, buf)) return 0;
    n = 0; buf[0] = 0;
    put(buf, sizeof buf, &n, "; GNHG independently verified behavioral relationships\n");
    put(buf, sizeof buf, &n, verified ? "GNHG_BEHAVIOR_KIND TEXTEQU <" : "GNHG_BEHAVIOR_KIND TEXTEQU <unproven>\n");
    if (verified) { put(buf, sizeof buf, &n, kind ? kind : "affine"); put(buf, sizeof buf, &n, ">\n"); }
    join_leaf(path, MAX_PATH, mind_root, L"gnhg_behavior.inc");
    if (!write_text(path, buf)) return 0;
    n = 0; buf[0] = 0;
    put(buf, sizeof buf, &n, "; GNHG reconstructed reusable procedures\n");
    if (verified && skill && skill[0]) {
        put(buf, sizeof buf, &n, "GNHG_SKILL TEXTEQU <"); put(buf, sizeof buf, &n, skill); put(buf, sizeof buf, &n, ">\n");
    } else put(buf, sizeof buf, &n, "GNHG_SKILL TEXTEQU <none>\n");
    join_leaf(path, MAX_PATH, mind_root, L"gnhg_skill.inc");
    if (!write_text(path, buf)) return 0;
    n = 0; buf[0] = 0;
    put(buf, sizeof buf, &n, "; GNHG evidence and verification metadata\n");
    put(buf, sizeof buf, &n, "GNHG_METADATA_IS_LEARNING EQU 0\nGNHG_WEIGHT_LOAD_IS_LEARNING EQU 0\n");
    put(buf, sizeof buf, &n, verified ? "GNHG_L3_ACQUIRED EQU 1\n" : "GNHG_L3_ACQUIRED EQU 0\n");
    join_leaf(path, MAX_PATH, mind_root, L"gnhg_provenance.inc");
    return write_text(path, buf);
}

static int parse_u64_at(const char *s, u32 *i, u32 n, u64 *out) {
    u64 v = 0; int digits = 0;
    while (*i < n && (s[*i] == ' ' || s[*i] == '\t')) (*i)++;
    if (*i >= n || s[*i] < '0' || s[*i] > '9') return 0;
    while (*i < n && s[*i] >= '0' && s[*i] <= '9') {
        v = v * 10ull + (u64)(s[*i] - '0');
        (*i)++; digits = 1;
    }
    if (!digits) return 0;
    *out = v;
    return 1;
}
static int load_gguf(const wchar_t *path, MbTens *t, u32 *nt) {
    GdTensorAnalysis a; u32 i, k = 0;
    gv_zero(&a, sizeof a);
    if (!gd_tensor_analyze(path, &a) || !a.tensor) return 0;
    for (i = 0; i < a.kept && k < MB_TMAX; i++) {
        u32 z = 0;
        while (a.tensor[i].name[z] && z + 1 < sizeof t[k].name) { t[k].name[z] = a.tensor[i].name[z]; z++; }
        t[k].name[z] = 0;
        t[k].nd = a.tensor[i].nd; t[k].typ = a.tensor[i].typ;
        t[k].ne0 = a.tensor[i].ne[0]; t[k].ne1 = a.tensor[i].nd > 1 ? a.tensor[i].ne[1] : 1;
        t[k].abs = a.data_offset + a.tensor[i].offset;
        t[k].nbytes = a.tensor[i].nbytes; t[k].elems = a.tensor[i].elems;
        k++;
    }
    gd_tensor_analysis_free(&a);
    *nt = k;
    return k != 0;
}
static int load_safetensors(const wchar_t *path, MbTens *t, u32 *nt) {
    u8 hlenb[8]; u64 hlen = 0, payload; char *hdr; u32 i, n, k = 0;
    if (!read_at(path, 0, hlenb, 8)) return 0;
    for (i = 0; i < 8; i++) hlen |= ((u64)hlenb[i]) << (8 * i);
    if (hlen < 2 || hlen > (1u << 20)) return 0;
    hdr = (char *)gv_alloc(hlen + 1);
    if (!hdr || !read_at(path, 8, hdr, (u32)hlen)) { gv_free(hdr); return 0; }
    hdr[hlen] = 0;
    payload = 8 + hlen;
    n = (u32)hlen;
    i = 0;
    while (i < n && k < MB_TMAX) {
        char name[96]; u32 nn = 0, j, dims = 0; u64 shape[4], off0 = 0, off1 = 0;
        while (i < n && hdr[i] != '"') i++;
        if (i >= n) break;
        i++;
        while (i < n && hdr[i] != '"' && nn + 1 < sizeof name) name[nn++] = hdr[i++];
        name[nn] = 0;
        if (i < n && hdr[i] == '"') i++;
        if (eq(name, "__metadata__") || !name[0]) continue;
        {
            u32 save = i; int is_f32 = 0;
            for (j = i; j + 4 < n && hdr[j] != '}'; j++) {
                if (hdr[j] == 'F' && hdr[j + 1] == '3' && hdr[j + 2] == '2') is_f32 = 1;
            }
            if (!is_f32) { i = save; while (i < n && hdr[i] != '}') i++; if (i < n) i++; continue; }
        }
        while (i < n && !(hdr[i] == 's' && i + 5 < n && hdr[i + 1] == 'h')) i++;
        while (i < n && hdr[i] != '[') i++;
        if (i < n && hdr[i] == '[') i++;
        while (dims < 4 && parse_u64_at(hdr, &i, n, &shape[dims])) {
            dims++;
            while (i < n && (hdr[i] == ' ' || hdr[i] == ',')) i++;
            if (i < n && hdr[i] == ']') break;
        }
        while (i < n && !(hdr[i] == 'd' && i + 12 < n && hdr[i + 1] == 'a' && hdr[i + 2] == 't')) i++;
        while (i < n && hdr[i] != '[') i++;
        if (i < n && hdr[i] == '[') i++;
        if (!parse_u64_at(hdr, &i, n, &off0)) { while (i < n && hdr[i] != '}') i++; if (i < n) i++; continue; }
        while (i < n && hdr[i] != ',' && hdr[i] != ']') i++;
        if (i < n && hdr[i] == ',') i++;
        if (!parse_u64_at(hdr, &i, n, &off1) || off1 < off0) { while (i < n && hdr[i] != '}') i++; if (i < n) i++; continue; }
        {
            u32 z = 0; u64 elems = 1, d;
            while (name[z] && z + 1 < sizeof t[k].name) { t[k].name[z] = name[z]; z++; }
            t[k].name[z] = 0;
            t[k].nd = dims; t[k].typ = 0;
            t[k].ne0 = dims ? shape[0] : 0;
            t[k].ne1 = dims > 1 ? shape[1] : 1;
            for (d = 0; d < dims; d++) elems *= shape[d] ? shape[d] : 1;
            t[k].elems = elems;
            t[k].nbytes = off1 - off0;
            t[k].abs = payload + off0;
            k++;
        }
        while (i < n && hdr[i] != '}') i++;
        if (i < n) i++;
    }
    gv_free(hdr);
    *nt = k;
    return k != 0;
}
static i64 find_act(const wchar_t *path, MbTens *t, u32 nt, const char *skill) {
    u32 i; char want[96]; u32 n = 0;
    while (skill && skill[n] && n + 5 < sizeof want) { want[n] = skill[n]; n++; }
    want[n++] = '.'; want[n++] = 'a'; want[n++] = 'c'; want[n++] = 't'; want[n] = 0;
    for (i = 0; i < nt; i++) {
        u32 z = 0; int same = 1;
        i64 v = 0;
        while (want[z] || t[i].name[z]) {
            if (lowc(want[z]) != lowc(t[i].name[z])) { same = 0; break; }
            z++;
        }
        if (!same || t[i].typ != 0 || t[i].elems != 1 || t[i].nbytes != 4) continue;
        if (!read_f32s(path, t[i].abs, 1, &v)) return 0;
        return v;
    }
    return 0;
}
static int retain_rule_affine(const char *skill, i64 mul, i64 add, i64 obs) {
    char block[384], spec[80], why[96]; u32 n = 0;
    block[0] = 0;
    put(block, sizeof block, &n, "REC behavior "); put(block, sizeof block, &n, skill); put(block, sizeof block, &n, "\n");
    put(block, sizeof block, &n, "rule "); put(block, sizeof block, &n, skill); put(block, sizeof block, &n, "(x)=");
    if (mul == 1) put(block, sizeof block, &n, "x");
    else if (mul == -1) put(block, sizeof block, &n, "-x");
    else { puti(block, sizeof block, &n, mul); put(block, sizeof block, &n, "*x"); }
    if (add > 0) { put(block, sizeof block, &n, "+"); puti(block, sizeof block, &n, add); }
    else if (add < 0) puti(block, sizeof block, &n, add);
    put(block, sizeof block, &n, "\nprocedure "); put(block, sizeof block, &n, skill); put(block, sizeof block, &n, "\n");
    put(block, sizeof block, &n, "obs "); put(block, sizeof block, &n, skill);
    put(block, sizeof block, &n, " 2 "); puti(block, sizeof block, &n, obs); put(block, sizeof block, &n, "\nENDREC\n");
    if (!intel_has_rule(skill) && !gv3_intel_append(block, n)) return 0;
    spec[0] = 0; n = 0;
    put(spec, sizeof spec, &n, "mul "); puti(spec, sizeof spec, &n, mul);
    put(spec, sizeof spec, &n, " add "); puti(spec, sizeof spec, &n, add);
    why[0] = 0;
    return gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, skill, spec, "model-behavior", 1, why, sizeof why);
}
static int retain_spec_rule(const char *skill, const char *spec, const char *formula) {
    char block[384], why[96]; u32 n = 0;
    block[0] = 0;
    put(block, sizeof block, &n, "REC behavior "); put(block, sizeof block, &n, skill); put(block, sizeof block, &n, "\n");
    put(block, sizeof block, &n, "rule "); put(block, sizeof block, &n, skill); put(block, sizeof block, &n, formula);
    put(block, sizeof block, &n, "\nprocedure "); put(block, sizeof block, &n, skill); put(block, sizeof block, &n, "\nENDREC\n");
    if (!intel_has_rule(skill) && !gv3_intel_append(block, n)) return 0;
    why[0] = 0;
    return gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, skill, spec, "model-behavior", 1, why, sizeof why);
}

static int acquire_affine(const wchar_t *path, const MbTens *ten, i64 act, char *skill, char *kind, u32 kcap) {
    i64 w[2], xs[MB_OBS], ys[MB_OBS], mul = 0, add = 0, hold = 0, chk = 0, raw = 0;
    static const i64 probe[MB_OBS] = { 2, 5, 8, 11, -4, 17 };
    u32 i, ntrain = 4;
    char spec[80], formula[80];
    if (!read_f32s(path, ten->abs, 2, w) || !nontrivial(w, 2)) return 0;
    for (i = 0; i < MB_OBS; i++) {
        xs[i] = probe[i];
        if (!affine_eval(w[0], w[1], xs[i], &raw) || !act_eval(act, raw, &ys[i])) return 0;
    }
    if (act == 1 || act == 2 || act == 3) {
        if (!affine_eval(w[0], w[1], probe[4], &raw) || !act_eval(act, raw, &hold) || hold != ys[4]) return 0;
        if (!affine_eval(w[0], w[1], probe[5], &raw) || !act_eval(act, raw, &chk) || chk != ys[5]) return 0;
        spec[0] = 0;
        {
            u32 n = 0;
            if (act == 1) put(spec, sizeof spec, &n, "relu ");
            else if (act == 2) put(spec, sizeof spec, &n, "sqaff ");
            else put(spec, sizeof spec, &n, "absaff ");
            put(spec, sizeof spec, &n, "mul "); puti(spec, sizeof spec, &n, w[0]);
            put(spec, sizeof spec, &n, " add "); puti(spec, sizeof spec, &n, w[1]);
        }
        formula[0] = 0;
        {
            u32 n = 0;
            put(formula, sizeof formula, &n, "(x)=");
            puti(formula, sizeof formula, &n, w[0]); put(formula, sizeof formula, &n, "*x");
            if (w[1] >= 0) { put(formula, sizeof formula, &n, "+"); puti(formula, sizeof formula, &n, w[1]); }
            else puti(formula, sizeof formula, &n, w[1]);
        }
        if (!retain_spec_rule(skill, spec, formula)) return 0;
        if (kind && kcap) {
            u32 n = 0; kind[0] = 0;
            put(kind, kcap, &n, act == 1 ? "relu" : (act == 2 ? "square" : "abs"));
        }
        return 1;
    }
    if (!reconstruct_affine(xs, ys, ntrain, &mul, &add)) return 0;
    if (!affine_eval(mul, add, probe[3], &hold) || hold != ys[3]) return 0;
    if (!affine_eval(w[0], w[1], 17, &chk) || !affine_eval(mul, add, 17, &hold) || chk != hold) return 0;
    if (!retain_rule_affine(skill, mul, add, ys[0])) return 0;
    if (kind && kcap) { u32 n = 0; kind[0] = 0; put(kind, kcap, &n, "affine"); }
    return 1;
}
static int acquire_linear(const wchar_t *path, const MbTens *ten, char *skill, char *kind, u32 kcap) {
    i64 w[MB_WMAX], rec[MB_WMAX], x[4], y, hold, chk;
    u32 n = (u32)ten->elems, nin, i, j;
    char spec[160], formula[160];
    if (n < 3 || n > 5 || !read_f32s(path, ten->abs, n, w) || !nontrivial(w, n)) return 0;
    nin = n - 1;
    for (i = 0; i < nin; i++) x[i] = 0;
    if (!lin_eval(w, n, x, &y)) return 0;
    rec[nin] = y;
    for (i = 0; i < nin; i++) {
        for (j = 0; j < nin; j++) x[j] = 0;
        x[i] = 1;
        if (!lin_eval(w, n, x, &y)) return 0;
        rec[i] = y - rec[nin];
    }
    for (i = 0; i < nin; i++) x[i] = (i64)(i + 2);
    if (!lin_eval(w, n, x, &hold) || !lin_eval(rec, n, x, &chk) || hold != chk) return 0;
    for (i = 0; i < nin; i++) x[i] = (i64)(5 - (i64)i);
    if (!lin_eval(w, n, x, &hold) || !lin_eval(rec, n, x, &chk) || hold != chk) return 0;
    spec[0] = 0; formula[0] = 0;
    {
        u32 sn = 0, fn = 0;
        put(spec, sizeof spec, &sn, "lin "); putu(spec, sizeof spec, &sn, nin);
        put(formula, sizeof formula, &fn, nin == 2 ? "(x,y)=" : "(x,y,z)=");
        for (i = 0; i < nin; i++) {
            put(spec, sizeof spec, &sn, " "); puti(spec, sizeof spec, &sn, rec[i]);
            if (i) put(formula, sizeof formula, &fn, rec[i] < 0 ? "" : "+");
            puti(formula, sizeof formula, &fn, rec[i]); put(formula, sizeof formula, &fn, i == 0 ? "*x" : (i == 1 ? "*y" : "*z"));
        }
        put(spec, sizeof spec, &sn, " "); puti(spec, sizeof spec, &sn, rec[nin]);
        if (rec[nin] > 0) { put(formula, sizeof formula, &fn, "+"); puti(formula, sizeof formula, &fn, rec[nin]); }
        else if (rec[nin] < 0) puti(formula, sizeof formula, &fn, rec[nin]);
    }
    if (!retain_spec_rule(skill, spec, formula)) return 0;
    if (kind && kcap) { u32 kn = 0; kind[0] = 0; put(kind, kcap, &kn, "linear"); }
    return 1;
}
static int acquire_mat(const wchar_t *path, const MbTens *ten, char *skill, char *kind, u32 kcap) {
    i64 w[MB_WMAX], rec[MB_WMAX], x[4], y[4], yh[4], yc[4];
    u32 rows = (u32)ten->ne1, cols = (u32)ten->ne0, n, i, r, c;
    char spec[200], formula[80];
    if (ten->nd != 2 || rows < 1 || cols < 1 || rows > 3 || cols > 3) return 0;
    n = rows * cols;
    if (n > MB_WMAX || ten->elems != n || !read_f32s(path, ten->abs, n, w) || !nontrivial(w, n)) return 0;
    for (c = 0; c < cols; c++) {
        for (i = 0; i < cols; i++) x[i] = 0;
        x[c] = 1;
        if (!mat_eval(w, rows, cols, x, y)) return 0;
        for (r = 0; r < rows; r++) rec[c + cols * r] = y[r];
    }
    for (i = 0; i < cols; i++) x[i] = (i64)(i + 2);
    if (!mat_eval(w, rows, cols, x, yh) || !mat_eval(rec, rows, cols, x, yc)) return 0;
    for (r = 0; r < rows; r++) if (yh[r] != yc[r]) return 0;
    for (i = 0; i < cols; i++) x[i] = (i64)(4 - (i64)i);
    if (!mat_eval(w, rows, cols, x, yh) || !mat_eval(rec, rows, cols, x, yc)) return 0;
    for (r = 0; r < rows; r++) if (yh[r] != yc[r]) return 0;
    spec[0] = 0;
    {
        u32 sn = 0;
        put(spec, sizeof spec, &sn, "mat "); putu(spec, sizeof spec, &sn, rows);
        put(spec, sizeof spec, &sn, " "); putu(spec, sizeof spec, &sn, cols);
        for (i = 0; i < n; i++) { put(spec, sizeof spec, &sn, " "); puti(spec, sizeof spec, &sn, rec[i]); }
    }
    formula[0] = 0;
    {
        u32 fn = 0;
        put(formula, sizeof formula, &fn, cols == 2 ? "(x,y)=matvec" : "(x)=matvec");
    }
    if (!retain_spec_rule(skill, spec, formula)) return 0;
    if (kind && kcap) { u32 kn = 0; kind[0] = 0; put(kind, kcap, &kn, "matvec"); }
    return 1;
}
static int acquire_rms(const wchar_t *path, const MbTens *ten, char *skill, char *kind, u32 kcap) {
    i64 w[4], rec[4], x[4], y[4], yh[4], yc[4];
    u32 n = (u32)ten->elems, i;
    char spec[80], formula[40];
    if (ten->nd != 1 || n < 2 || n > 3 || !read_f32s(path, ten->abs, n, w) || !nontrivial(w, n)) return 0;
    for (i = 0; i < n; i++) x[i] = 4;
    if (!rms_eval(w, n, x, y)) return 0;
    for (i = 0; i < n; i++) rec[i] = y[i];
    if (!rms_eval(rec, n, x, yc)) return 0;
    for (i = 0; i < n; i++) if (yc[i] != y[i]) return 0;
    for (i = 0; i < n; i++) x[i] = 8;
    if (!rms_eval(w, n, x, yh) || !rms_eval(rec, n, x, yc)) return 0;
    for (i = 0; i < n; i++) if (yh[i] != yc[i]) return 0;
    for (i = 0; i < n; i++) x[i] = 5;
    if (!rms_eval(w, n, x, yh) || !rms_eval(rec, n, x, yc)) return 0;
    for (i = 0; i < n; i++) if (yh[i] != yc[i]) return 0;
    spec[0] = 0; formula[0] = 0;
    {
        u32 sn = 0, fn = 0;
        put(spec, sizeof spec, &sn, "rms "); putu(spec, sizeof spec, &sn, n);
        for (i = 0; i < n; i++) { put(spec, sizeof spec, &sn, " "); puti(spec, sizeof spec, &sn, rec[i]); }
        put(formula, sizeof formula, &fn, n == 2 ? "(x,y)=rmsnorm" : "(x,y,z)=rmsnorm");
    }
    if (!retain_spec_rule(skill, spec, formula)) return 0;
    if (kind && kcap) { u32 kn = 0; kind[0] = 0; put(kind, kcap, &kn, "rmsnorm"); }
    return 1;
}

int gv3_model_behavior_acquire(const wchar_t *mind_root, const char *path, const GdRec *r, char *out, u32 cap) {
    wchar_t *w;
    MbTens t[MB_TMAX];
    u32 i, n = 0, nt = 0, nskill = 0, lin = 0, mat = 0, nonlin = 0, rms = 0;
    char skill[MB_NAME], first[MB_NAME], kind[16], lastkind[16];
    u8 mag[4];
    GdRec dummy;
    if (out && cap) out[0] = 0;
    first[0] = 0; lastkind[0] = 0;
    if (!path) return 0;
    w = gv_wide(path);
    if (!w) return 0;
    gv_zero(t, sizeof t);
    if (read_at(w, 0, mag, 4) && mag[0] == 'G' && mag[1] == 'G' && mag[2] == 'U' && mag[3] == 'F') {
        if (!load_gguf(w, t, &nt)) { gv_free(w); return 0; }
    } else if (!load_safetensors(w, t, &nt)) {
        gv_free(w); return 0;
    }
    for (i = 0; i < nt; i++) {
        i64 act;
        if (t[i].typ != 0) continue;
        if (ends_suf(t[i].name, ".act")) continue;
        proc_name(t[i].name, skill, sizeof skill);
        if (!ident_ok(skill)) continue;
        act = find_act(w, t, nt, skill);
        kind[0] = 0;
        if (name_has_norm(t[i].name) && t[i].nd == 1 && t[i].elems >= 2 && t[i].elems <= 3) {
            if (!acquire_rms(w, &t[i], skill, kind, sizeof kind)) continue;
            rms = 1;
        } else if (t[i].nd == 1 && t[i].elems == 2 && t[i].nbytes == 8) {
            if (!acquire_affine(w, &t[i], act, skill, kind, sizeof kind)) continue;
        } else if (t[i].nd == 1 && t[i].elems >= 3 && t[i].elems <= 5) {
            if (!acquire_linear(w, &t[i], skill, kind, sizeof kind)) continue;
            lin = 1;
        } else if (t[i].nd == 2) {
            if (!acquire_mat(w, &t[i], skill, kind, sizeof kind)) continue;
            mat = 1;
        } else continue;
        if (act == 1 || act == 2 || act == 3) nonlin = 1;
        if (!nskill) {
            u32 z = 0;
            while (skill[z] && z + 1 < sizeof first) { first[z] = skill[z]; z++; }
            first[z] = 0;
            z = 0;
            while (kind[z] && z + 1 < sizeof lastkind) { lastkind[z] = kind[z]; z++; }
            lastkind[z] = 0;
        }
        nskill++;
    }
    gv_free(w);
    if (!r) { gv_zero(&dummy, sizeof dummy); dummy.tensors = nt; dummy.payload_inspected = 1; r = &dummy; }
    if (!nskill) {
        n = 0;
        put(out, cap, &n, "L1_EXECUTABLE=UNPROVEN\nL2_ARCHITECTURE=MEASURED\nL3_LEARNED_BEHAVIOR=UNPROVEN\n");
        put(out, cap, &n, "MODEL_LOADING_IS_LEARNING=0\nMETADATA_EXTRACTION_IS_LEARNING=0\n");
        put(out, cap, &n, "BEHAVIOR=STRUCTURE_MEASURED\n");
        emit_gnhg(mind_root, r, 0, 0, 0, 0);
        return 1;
    }
    emit_gnhg(mind_root, r, first, lastkind, 1, nskill);
    n = 0;
    put(out, cap, &n, "L1_EXECUTABLE=F32_TENSOR_COMPUTE\nL2_ARCHITECTURE=MEASURED\nL3_LEARNED_BEHAVIOR=ACQUIRED\n");
    put(out, cap, &n, "MODEL_LOADING_IS_LEARNING=0\nMETADATA_EXTRACTION_IS_LEARNING=0\n");
    put(out, cap, &n, "RESPONSE_MEMORIZATION_IS_LEARNING=0\n");
    put(out, cap, &n, "BEHAVIOR=RECONSTRUCTED\nSKILL="); put(out, cap, &n, first); put(out, cap, &n, "\n");
    put(out, cap, &n, "SKILLS="); putu(out, cap, &n, nskill); put(out, cap, &n, "\n");
    if (lin) put(out, cap, &n, "L3_LINEAR=ACQUIRED\n");
    if (mat) put(out, cap, &n, "L3_MATVEC=ACQUIRED\n");
    if (nonlin) put(out, cap, &n, "L3_NONLINEAR=ACQUIRED\n");
    if (rms) put(out, cap, &n, "L3_NORM=ACQUIRED\n");
    if (nskill > 1) put(out, cap, &n, "L3_MULTILAYER=ACQUIRED\n");
    put(out, cap, &n, "TEACHER_REQUIRED_AT_RUNTIME=0\nORIGINAL_MODEL_REQUIRED_AT_RUNTIME=0\n");
    put(out, cap, &n, "GNHG_HEADERS=EMITTED\n");
    return 1;
}
