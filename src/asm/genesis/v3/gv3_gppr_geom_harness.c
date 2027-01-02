/* Isolated Kernel32 GPPR geometry harness. No CRT. */
#include "gv3_gppr_geom.h"

static u32 g_fail;
static char g_log[16384];
static u32 g_logn;
static char g_counts[1024];
static char g_receipt[4096];

static const char *OUT_DIR = "E:\\rawrxd_build_tmp\\gppr\\geom";
static const char *HEAD = "80226b7fdbdbe1c4a868308617a2c31d29a22e40";
static const char *COMPILE =
    "cl /nologo /W3 /WX /GS- /Zl /O2 /I F:\\rawrxd\\src\\asm\\genesis\\v3 "
    "F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_gppr_geom.c "
    "F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_gppr_geom_harness.c "
    "/Fe:E:\\rawrxd_build_tmp\\gppr\\geom\\gv3_gppr_geom_harness.exe "
    "/Fo:E:\\rawrxd_build_tmp\\gppr\\geom\\ "
    "/link /NODEFAULTLIB /ENTRY:gppr_geom_entry /SUBSYSTEM:CONSOLE kernel32.lib";

static void h_cat(const char *s)
{
    while (s && *s && g_logn + 1u < sizeof g_log)
        g_log[g_logn++] = *s++;
    g_log[g_logn] = 0;
}

static void h_u32(u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    do {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && i);
    h_cat(t + i);
}

static void h_line(const char *k, const char *v)
{
    h_cat(k);
    h_cat("=");
    h_cat(v ? v : "");
    h_cat("\r\n");
}

static void h_kv(const char *k, u32 v)
{
    h_cat(k);
    h_cat("=");
    h_u32(v);
    h_cat("\r\n");
}

static void h_fail(const char *why)
{
    g_fail++;
    h_cat("FAIL ");
    h_cat(why);
    h_cat("\r\n");
}

static void h_pass(const char *name)
{
    h_cat("PASS ");
    h_cat(name);
    h_cat("\r\n");
}

static int h_contains(const char *s, const char *p)
{
    u32 i, j;
    if (!s || !p || !p[0])
        return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j] && s[i + j] == p[j]; j++) {
        }
        if (!p[j])
            return 1;
    }
    return 0;
}

static u32 h_count_prefix_lines(const char *s, const char *prefix)
{
    u32 n = 0, i, j, at_line = 1;
    if (!s || !prefix)
        return 0;
    for (i = 0; s[i]; i++) {
        if (at_line) {
            for (j = 0; prefix[j] && s[i + j] == prefix[j]; j++) {
            }
            if (!prefix[j])
                n++;
            at_line = 0;
        }
        if (s[i] == '\n')
            at_line = 1;
    }
    return n;
}

static int h_join(char *dst, u32 cap, const char *dir, const char *name)
{
    u32 n = 0, i;
    if (!dst || !cap || !dir || !name)
        return 0;
    for (i = 0; dir[i] && n + 1u < cap; i++)
        dst[n++] = dir[i];
    if (n + 1u >= cap)
        return 0;
    dst[n++] = '\\';
    for (i = 0; name[i] && n + 1u < cap; i++)
        dst[n++] = name[i];
    if (name[i])
        return 0;
    dst[n] = 0;
    return 1;
}

static int h_write(const char *path, const void *data, u32 len)
{
    HANDLE f;
    DWORD wrote = 0;
    if (!path || (!data && len))
        return 0;
    f = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE)
        return 0;
    if (len && !WriteFile(f, data, len, &wrote, 0)) {
        CloseHandle(f);
        return 0;
    }
    CloseHandle(f);
    return wrote == len;
}

static void h_stdout(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD wrote = 0;
    if (out && out != INVALID_HANDLE_VALUE)
        WriteFile(out, g_log, g_logn, &wrote, 0);
}

static int h_hex_eq(const char *a, const char *b)
{
    u32 i;
    if (!a || !b)
        return 0;
    for (i = 0; i < 64; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return a[64] == 0 && b[64] == 0;
}

static int count_kinds(const GpprMesh *m, u32 *terrain, u32 *cliff, u32 *rock, u32 *ruin, u32 *veg)
{
    u32 i;
    GpprPart p;
    if (terrain)
        *terrain = 0;
    if (cliff)
        *cliff = 0;
    if (rock)
        *rock = 0;
    if (ruin)
        *ruin = 0;
    if (veg)
        *veg = 0;
    for (i = 0; i < m->nparts; i++) {
        if (gv3_gppr_geom_part(m, i, &p) != GPPR_OK)
            return 0;
        if (p.kind == GPPR_KIND_TERRAIN && terrain)
            (*terrain)++;
        else if (p.kind == GPPR_KIND_CLIFF && cliff)
            (*cliff)++;
        else if (p.kind == GPPR_KIND_ROCK && rock)
            (*rock)++;
        else if (p.kind == GPPR_KIND_RUIN && ruin)
            (*ruin)++;
        else if (p.kind == GPPR_KIND_VEG && veg)
            (*veg)++;
    }
    return 1;
}

static int emit_seed(u32 seed, const char *obj_name, const char *sha_name, char *hex, u32 *nv, u32 *nt,
                     u32 *np, u32 *ni, char *obj, u32 obj_cap)
{
    GpprMesh mesh;
    GpprDesc desc;
    u32 written = 0;
    char path[260];
    char sha_txt[80];
    int rc;
    rc = gv3_gppr_geom_create(&mesh, 0, 0, 0, 0);
    if (rc != GPPR_OK)
        return rc;
    rc = gv3_gppr_geom_default_desc(seed, &desc);
    if (rc != GPPR_OK) {
        gv3_gppr_geom_destroy(&mesh);
        return rc;
    }
    desc.seed = seed;
    rc = gv3_gppr_geom_generate(&mesh, &desc);
    if (rc != GPPR_OK) {
        gv3_gppr_geom_destroy(&mesh);
        return rc;
    }
    rc = gv3_gppr_geom_counts(&mesh, nv, nt, np, ni);
    if (rc != GPPR_OK) {
        gv3_gppr_geom_destroy(&mesh);
        return rc;
    }
    rc = gv3_gppr_geom_hash_hex(&mesh, hex, 65);
    if (rc != GPPR_OK) {
        gv3_gppr_geom_destroy(&mesh);
        return rc;
    }
    rc = gv3_gppr_geom_obj(&mesh, obj, obj_cap, &written);
    if (rc != GPPR_OK) {
        gv3_gppr_geom_destroy(&mesh);
        return rc;
    }
    if (!h_join(path, sizeof path, OUT_DIR, obj_name) || !h_write(path, obj, written)) {
        gv3_gppr_geom_destroy(&mesh);
        return GPPR_IO;
    }
    sha_txt[0] = 0;
    {
        u32 i;
        for (i = 0; i < 64; i++)
            sha_txt[i] = hex[i];
        sha_txt[64] = '\r';
        sha_txt[65] = '\n';
        sha_txt[66] = 0;
    }
    if (!h_join(path, sizeof path, OUT_DIR, sha_name) || !h_write(path, sha_txt, 66)) {
        gv3_gppr_geom_destroy(&mesh);
        return GPPR_IO;
    }
    gv3_gppr_geom_destroy(&mesh);
    return GPPR_OK;
}

void __stdcall gppr_geom_entry(void)
{
    GpprMesh a, b, tiny;
    GpprDesc da, db, overflow;
    char hex_a1[65], hex_a2[65], hex_b[65];
    char *obj;
    u32 obj_cap = GPPR_OBJ_MAX;
    u32 nva = 0, nta = 0, npa = 0, nia = 0;
    u32 nvb = 0, ntb = 0, npb = 0, nib = 0;
    u32 vcount, fcount, terrain = 0, cliff = 0, rock = 0, ruin = 0, veg = 0;
    u32 seed_a = 0xC0FFEEu;
    u32 seed_b = 0xBADC0DEu;
    i32 hy = 0;
    char path[260];
    u32 cn = 0, rn = 0;
    int rc;

    g_fail = 0;
    g_logn = 0;
    g_log[0] = 0;
    CreateDirectoryA("E:\\rawrxd_build_tmp\\gppr", 0);
    CreateDirectoryA(OUT_DIR, 0);

    h_cat("GPPR-GEOM HARNESS\r\n");
    h_line("HEAD", HEAD);
    h_kv("PHOTOREAL_CLAIMED", (u32)gv3_gppr_geom_photoreal_claimed());
    h_kv("UNRESTRICTED_3D_CLAIMED", (u32)gv3_gppr_geom_unrestricted_3d_claimed());

    if (gv3_gppr_geom_default_desc(seed_a, &da) != GPPR_OK)
        h_fail("default_desc_a");
    else
        h_pass("default_desc_a");
    if (gv3_gppr_geom_default_desc(seed_b, &db) != GPPR_OK)
        h_fail("default_desc_b");
    else
        h_pass("default_desc_b");

    if (gv3_gppr_geom_create(&a, 0, 0, 0, 0) != GPPR_OK)
        h_fail("create_a");
    else
        h_pass("create_a");
    rc = gv3_gppr_geom_generate(&a, &da);
    if (rc != GPPR_OK) {
        h_fail("generate_a");
        h_kv("GENERATE_A_RC", (u32)(-rc));
    } else {
        h_pass("generate_a");
    }
    if (gv3_gppr_geom_counts(&a, &nva, &nta, &npa, &nia) != GPPR_OK)
        h_fail("counts_a");
    if (nva > 8u && nta > 12u)
        h_pass("not_cube_counts");
    else
        h_fail("not_cube_counts");
    if (!count_kinds(&a, &terrain, &cliff, &rock, &ruin, &veg) || !terrain || !cliff || !rock || !ruin || !veg)
        h_fail("parts_all_kinds");
    else
        h_pass("parts_all_kinds");
    if (nia == 0)
        h_fail("veg_instances");
    else
        h_pass("veg_instances");
    if (gv3_gppr_geom_hash_hex(&a, hex_a1, 65) != GPPR_OK)
        h_fail("hash_a1");
    else
        h_pass("hash_a1");
    if (gv3_gppr_geom_sample_height(&a, 0, 0, &hy) != GPPR_OK)
        h_fail("sample_height");
    else
        h_pass("sample_height");

    if (gv3_gppr_geom_create(&b, 0, 0, 0, 0) != GPPR_OK)
        h_fail("create_b");
    rc = gv3_gppr_geom_generate(&b, &da);
    if (rc != GPPR_OK)
        h_fail("generate_a_repeat");
    else
        h_pass("generate_a_repeat");
    if (gv3_gppr_geom_hash_hex(&b, hex_a2, 65) != GPPR_OK || !h_hex_eq(hex_a1, hex_a2))
        h_fail("seed_stability");
    else
        h_pass("seed_stability");
    gv3_gppr_geom_destroy(&b);

    rc = gv3_gppr_geom_generate(&a, &db);
    if (rc != GPPR_OK)
        h_fail("generate_b");
    else
        h_pass("generate_b");
    if (gv3_gppr_geom_counts(&a, &nvb, &ntb, &npb, &nib) != GPPR_OK)
        h_fail("counts_b");
    if (gv3_gppr_geom_hash_hex(&a, hex_b, 65) != GPPR_OK)
        h_fail("hash_b");
    if (h_hex_eq(hex_a1, hex_b))
        h_fail("seed_variation");
    else
        h_pass("seed_variation");

    obj = (char *)VirtualAlloc(0, obj_cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!obj)
        h_fail("obj_alloc");
    else {
        u32 written = 0;
        if (gv3_gppr_geom_generate(&a, &da) != GPPR_OK)
            h_fail("regen_a_for_obj");
        if (gv3_gppr_geom_obj(&a, obj, obj_cap, &written) != GPPR_OK)
            h_fail("obj_export");
        else
            h_pass("obj_export");
        vcount = h_count_prefix_lines(obj, "v ");
        fcount = h_count_prefix_lines(obj, "f ");
        if (vcount > 8u && fcount > 12u && h_contains(obj, "o terrain") && h_contains(obj, "o rock") &&
            h_contains(obj, "o ruin") && h_contains(obj, "o veg") && h_contains(obj, "o cliff"))
            h_pass("obj_not_cube");
        else
            h_fail("obj_not_cube");
        VirtualFree(obj, 0, MEM_RELEASE);
    }

    if (gv3_gppr_geom_create(&tiny, 32, 32, 8, 8) != GPPR_OK)
        h_fail("create_tiny");
    overflow = da;
    overflow.grid = GPPR_GRID_DEFAULT;
    rc = gv3_gppr_geom_generate(&tiny, &overflow);
    if (rc != GPPR_CAPACITY)
        h_fail("capacity_fail_closed");
    else
        h_pass("capacity_fail_closed");
    if (tiny.nverts != 0 || tiny.ntris != 0)
        h_fail("capacity_clears_mesh");
    else
        h_pass("capacity_clears_mesh");
    gv3_gppr_geom_destroy(&tiny);

    if (gv3_gppr_geom_generate(0, &da) != GPPR_INVALID)
        h_fail("fail_closed_null_mesh");
    else
        h_pass("fail_closed_null_mesh");
    if (gv3_gppr_geom_generate(&a, 0) != GPPR_INVALID)
        h_fail("fail_closed_null_desc");
    else
        h_pass("fail_closed_null_desc");
    if (gv3_gppr_geom_photoreal_claimed() != 0)
        h_fail("no_photoreal_claim");
    else
        h_pass("no_photoreal_claim");
    if (gv3_gppr_geom_unrestricted_3d_claimed() != 0)
        h_fail("no_unrestricted_3d_claim");
    else
        h_pass("no_unrestricted_3d_claim");

    obj = (char *)VirtualAlloc(0, obj_cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!obj) {
        h_fail("artifact_alloc");
    } else {
        rc = emit_seed(seed_a, "seed_A.obj", "seed_A.sha256", hex_a1, &nva, &nta, &npa, &nia, obj, obj_cap);
        if (rc != GPPR_OK)
            h_fail("emit_seed_a");
        else
            h_pass("emit_seed_a");
        rc = emit_seed(seed_b, "seed_B.obj", "seed_B.sha256", hex_b, &nvb, &ntb, &npb, &nib, obj, obj_cap);
        if (rc != GPPR_OK)
            h_fail("emit_seed_b");
        else
            h_pass("emit_seed_b");
        VirtualFree(obj, 0, MEM_RELEASE);
    }

    h_line("SEED_A", "12648430");
    h_kv("SEED_A_VERTS", nva);
    h_kv("SEED_A_TRIS", nta);
    h_kv("SEED_A_PARTS", npa);
    h_kv("SEED_A_INST", nia);
    h_line("SEED_A_SHA256", hex_a1);
    h_line("SEED_B", "195936478");
    h_kv("SEED_B_VERTS", nvb);
    h_kv("SEED_B_TRIS", ntb);
    h_kv("SEED_B_PARTS", npb);
    h_kv("SEED_B_INST", nib);
    h_line("SEED_B_SHA256", hex_b);
    h_kv("FAILS", g_fail);
    h_line("RESULT", g_fail ? "FAIL" : "PASS");
    h_cat("PHOTOREALISM=NOT_CLAIMED\r\n");
    h_cat("UNRESTRICTED_3D=NOT_CLAIMED\r\n");
    h_cat("MIND_IDE_WIRING=NOT_RUN\r\n");
    h_cat("CMAKE_WIRING=NOT_RUN\r\n");
    h_cat("PRODUCT_PATH=NOT_RUN\r\n");
    h_cat("PROMOTE=0\r\nCERTIFIED=0\r\nRELEASE=HELD\r\n");

    g_counts[0] = 0;
    /* Build counts.txt without CRT. */
    {
        char tmp[32];
        u32 i;
#define PUTS_COUNTS(s)                          \
    do {                                        \
        const char *_s = (s);                   \
        while (*_s && cn + 1u < sizeof g_counts)  \
            g_counts[cn++] = *_s++;               \
        g_counts[cn] = 0;                         \
    } while (0)
#define PUTU_COUNTS(v)                          \
    do {                                        \
        u32 _v = (v);                           \
        u32 _i = 11;                            \
        tmp[11] = 0;                            \
        do {                                    \
            tmp[--_i] = (char)('0' + (_v % 10u)); \
            _v /= 10u;                          \
        } while (_v && _i);                     \
        PUTS_COUNTS(tmp + _i);                  \
    } while (0)
        PUTS_COUNTS("SEED_A=12648430\r\nVERTS_A=");
        PUTU_COUNTS(nva);
        PUTS_COUNTS("\r\nTRIS_A=");
        PUTU_COUNTS(nta);
        PUTS_COUNTS("\r\nPARTS_A=");
        PUTU_COUNTS(npa);
        PUTS_COUNTS("\r\nINST_A=");
        PUTU_COUNTS(nia);
        PUTS_COUNTS("\r\nSHA256_A=");
        PUTS_COUNTS(hex_a1);
        PUTS_COUNTS("\r\nSEED_B=195936478\r\nVERTS_B=");
        PUTU_COUNTS(nvb);
        PUTS_COUNTS("\r\nTRIS_B=");
        PUTU_COUNTS(ntb);
        PUTS_COUNTS("\r\nPARTS_B=");
        PUTU_COUNTS(npb);
        PUTS_COUNTS("\r\nINST_B=");
        PUTU_COUNTS(nib);
        PUTS_COUNTS("\r\nSHA256_B=");
        PUTS_COUNTS(hex_b);
        PUTS_COUNTS("\r\nSEED_STABILITY=");
        PUTS_COUNTS(h_hex_eq(hex_a1, hex_a2) ? "PASS" : "FAIL");
        PUTS_COUNTS("\r\nSEED_VARIATION=");
        PUTS_COUNTS(!h_hex_eq(hex_a1, hex_b) ? "PASS" : "FAIL");
        PUTS_COUNTS("\r\n");
        (void)i;
#undef PUTS_COUNTS
#undef PUTU_COUNTS
    }
    if (h_join(path, sizeof path, OUT_DIR, "counts.txt"))
        h_write(path, g_counts, cn);
    if (h_join(path, sizeof path, OUT_DIR, "harness_stdout.txt"))
        h_write(path, g_log, g_logn);

    g_receipt[0] = 0;
    {
#define PUTS_R(s)                               \
    do {                                        \
        const char *_s = (s);                   \
        while (*_s && rn + 1u < sizeof g_receipt) \
            g_receipt[rn++] = *_s++;              \
        g_receipt[rn] = 0;                        \
    } while (0)
        PUTS_R("TASK_ID=GPPR-GEOM\r\n");
        PUTS_R("ROLE=BACKGROUND_WORKER\r\n");
        PUTS_R("REPO=F:\\rawrxd\r\n");
        PUTS_R("BRANCH=codex/genesis-native-push\r\n");
        PUTS_R("HEAD=");
        PUTS_R(HEAD);
        PUTS_R("\r\nMOTD_ACK=1\r\n");
        PUTS_R("FILES=\r\n");
        PUTS_R("  F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_gppr_geom.h\r\n");
        PUTS_R("  F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_gppr_geom.c\r\n");
        PUTS_R("  F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_gppr_geom_harness.c\r\n");
        PUTS_R("COMPILE_COMMAND=\r\n  ");
        PUTS_R(COMPILE);
        PUTS_R("\r\nHARNESS_RESULT=");
        PUTS_R(g_fail ? "FAIL" : "PASS");
        PUTS_R("\r\nFAILS=");
        {
            char t[12];
            u32 v = g_fail, i = 11;
            t[11] = 0;
            do {
                t[--i] = (char)('0' + (v % 10u));
                v /= 10u;
            } while (v && i);
            PUTS_R(t + i);
        }
        PUTS_R("\r\nSEED_A=12648430\r\nSEED_A_SHA256=");
        PUTS_R(hex_a1);
        PUTS_R("\r\nSEED_B=195936478\r\nSEED_B_SHA256=");
        PUTS_R(hex_b);
        PUTS_R("\r\nSEED_STABILITY=");
        PUTS_R(h_hex_eq(hex_a1, hex_a2) ? "PASS" : "FAIL");
        PUTS_R("\r\nSEED_VARIATION=");
        PUTS_R(!h_hex_eq(hex_a1, hex_b) ? "PASS" : "FAIL");
        PUTS_R("\r\nNOT_CLAIMED=photorealism,unrestricted_3d,Mind/IDE completion,CMake wiring,product-path,full GPPR pipeline\r\n");
        PUTS_R("NOT_RUN=CMake wiring,Mind wiring,material,render,canonical genesis.exe\r\n");
        PUTS_R("COMMIT=0\r\nPUSH=0\r\nPROMOTE=0\r\nCERTIFIED=0\r\nRELEASE=HELD\r\nTIP_CLIMB=HOLD\r\n");
        PUTS_R("NEXT_PARENT_ACTION=CMake and Mind wiring of gv3_gppr_geom into the GPPR pipeline\r\n");
#undef PUTS_R
    }
    if (h_join(path, sizeof path, OUT_DIR, "RECEIPT.txt"))
        h_write(path, g_receipt, rn);

    gv3_gppr_geom_destroy(&a);
    h_stdout();
    ExitProcess(g_fail ? 1u : 0u);
}
