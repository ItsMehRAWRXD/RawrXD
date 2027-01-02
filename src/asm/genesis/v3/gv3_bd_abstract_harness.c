/* Isolated Kernel32 knowledge-abstraction harness. No CRT.
   BD-A07: compose knowledge from two fixture documents and independently check. */
#include "gv3_bd_abstract.h"
#include "gv3_sem.h"
#include "gv3_digest.h"
#include "gv3_anag_recon.h"
#include "gv3_gsr.h"

static u32 g_fail;
static u32 g_pass;
static HANDLE g_log;
static HANDLE g_out;

/* Isolated RAMF CLI symbols. Retention uses RAMF_Open/Write/Read, not skills. */
u64 SkillHash(const void *p, u64 n)
{
    const u8 *b = (const u8 *)p;
    u64 h = 14695981039346656037ull;
    if (!b)
        return h;
    while (n--) {
        h ^= *b++;
        h *= 1099511628211ull;
    }
    return h;
}
int SkillRamfSave(GvReg *r, const wchar_t *path)
{
    (void)r;
    (void)path;
    return 0;
}
int SkillRamfLoad(GvReg *r, const wchar_t *path)
{
    (void)r;
    (void)path;
    return 0;
}
void *memmove(void *d, const void *s, unsigned __int64 n);
#pragma function(memmove)
void *memmove(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *a = (unsigned char *)d;
    const unsigned char *b = (const unsigned char *)s;
    unsigned __int64 i;
    if (a == b || !n)
        return d;
    if (a < b) {
        for (i = 0; i < n; i++)
            a[i] = b[i];
    } else {
        for (i = n; i; i--)
            a[i - 1] = b[i - 1];
    }
    return d;
}

static u32 h_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void h_write(HANDLE h, const char *s)
{
    DWORD w;
    if (!h || h == INVALID_HANDLE_VALUE || !s)
        return;
    WriteFile(h, s, h_len(s), &w, 0);
    FlushFileBuffers(h);
}

static void h_puts(const char *s)
{
    h_write(g_out, s);
    h_write(g_log, s);
}

static void h_putn(i64 v)
{
    char t[24];
    u32 i = 24;
    u64 x;
    DWORD w;
    if (v < 0) {
        h_puts("-");
        x = (u64)(-v);
    } else
        x = (u64)v;
    if (!x) {
        h_puts("0");
        return;
    }
    while (x) {
        t[--i] = (char)('0' + (x % 10ull));
        x /= 10ull;
    }
    if (g_out)
        WriteFile(g_out, t + i, 24 - i, &w, 0);
    if (g_log && g_log != INVALID_HANDLE_VALUE)
        WriteFile(g_log, t + i, 24 - i, &w, 0);
}

static int h_eq(const char *a, const char *b)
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

static int h_contains(const char *s, const char *n)
{
    u32 i, j, ns, nn;
    if (!s || !n)
        return 0;
    ns = h_len(s);
    nn = h_len(n);
    if (!nn || nn > ns)
        return 0;
    for (i = 0; i + nn <= ns; i++) {
        for (j = 0; j < nn; j++) {
            char a = s[i + j], b = n[j];
            if (a >= 'A' && a <= 'Z')
                a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z')
                b = (char)(b + 32);
            if (a != b)
                break;
        }
        if (j == nn)
            return 1;
    }
    return 0;
}

static void h_check(const char *name, int ok)
{
    h_puts(ok ? "PASS " : "FAIL ");
    h_puts(name);
    h_puts("\r\n");
    if (ok)
        g_pass++;
    else
        g_fail++;
}

static int h_mkdirs(void)
{
    CreateDirectoryA("E:\\rawrxd_build_tmp", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\bigdaddyg2", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08", 0);
    CreateDirectoryA("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\fixtures", 0);
    return 1;
}

static int h_write_file(const char *path, const char *text)
{
    HANDLE h;
    DWORD w;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    WriteFile(h, text, h_len(text), &w, 0);
    CloseHandle(h);
    return w == h_len(text);
}

static int h_read_file(const char *path, char *out, u32 cap, u32 *n)
{
    HANDLE h;
    DWORD got = 0, sz;
    if (n)
        *n = 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz + 1u > cap) {
        CloseHandle(h);
        return 0;
    }
    if (!ReadFile(h, out, sz, &got, 0) || got != sz) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    out[sz] = 0;
    if (n)
        *n = sz;
    return 1;
}

static int h_parse_after(const char *s, const char *key, i64 *out)
{
    u32 i, k;
    u64 v = 0;
    int any = 0;
    for (i = 0; s[i]; i++) {
        u32 m = 0;
        while (key[m] && s[i + m]) {
            char a = s[i + m], b = key[m];
            if (a >= 'A' && a <= 'Z')
                a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z')
                b = (char)(b + 32);
            if (a != b)
                break;
            m++;
        }
        if (key[m])
            continue;
        k = i + m;
        while (s[k] == ' ' || s[k] == '\t')
            k++;
        while (s[k] >= '0' && s[k] <= '9') {
            any = 1;
            v = v * 10ull + (u64)(s[k] - '0');
            k++;
        }
        if (any) {
            *out = (i64)v;
            return 1;
        }
    }
    return 0;
}

static int h_parse_requires_count(const char *s, i64 *out)
{
    u32 i;
    u64 v = 0;
    int any = 0;
    if (!h_contains(s, "requires"))
        return 0;
    for (i = 0; s[i]; i++) {
        if (s[i] >= '0' && s[i] <= '9') {
            any = 1;
            v = v * 10ull + (u64)(s[i] - '0');
            while (s[i + 1] >= '0' && s[i + 1] <= '9') {
                i++;
                v = v * 10ull + (u64)(s[i] - '0');
            }
            *out = (i64)v;
            return any;
        }
    }
    return 0;
}

static void h_copy_field(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    d[0] = 0;
    if (!s)
        return;
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

void bd_abs_entry(void)
{
    static const char *DOC_A =
        "The north workshop holds 12 copper coils.\r\n"
        "Each copper coil has a mass of 3 kilograms.\r\n"
        "The workshop stores coils on rack seven.\r\n"
        "Rule: copper coils must be stored indoors.\r\n"
        "Relationship: north workshop contains copper coils.\r\n"
        "Concept: copper coil is a reusable winding component.\r\n"
        "Fact: coil material is copper.\r\n";
    static const char *DOC_B =
        "The shipping plan requires 4 copper coils per crate.\r\n"
        "Equation: crate_mass = coil_count * coil_mass\r\n"
        "Rule: a filled crate must not exceed 40 kilograms.\r\n"
        "Relationship: crate contains copper coils.\r\n"
        "Concept: crate is a reusable shipping unit.\r\n"
        "Fact: crate destination is mill dock.\r\n";
    static const char *DOC_D =
        "architecture fixturefam\r\n"
        "family fixturefam\r\n"
        "layers 8\r\n"
        "heads 4\r\n"
        "vocab 256\r\n";
    static char retain[BD_ABS_RETAIN];
    static char sealed[AR_STORE_MAX];
    static char recon[AR_OUT_MAX];
    static char src_a[2048];
    static char src_b[2048];
    static char concepts[2048];
    static char rules[2048];
    static char ramfbuf[BD_ABS_RETAIN];
    char ans[256];
    char know[256];
    RamfStore *ramf = 0;
    int ramf_err = 0;
    u32 ramf_n = 0;
    u64 ramf_ver = 0;
    i64 reloaded = 0;
    i64 composed = 0, mass = 0, count = 0, expected = 0, single = 0;
    u32 rn = 0, sn = 0, recn = 0, cn = 0, rln = 0, i;
    int rc;
    BdAbsItem it;
    GdRec rec;
    GsrRule gr;
    u32 nfact, neq, nrule, nrel, ncon;

    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    h_mkdirs();
    g_log = CreateFileA("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\harness.log",
                        GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);

    h_puts("BD08_HARNESS_BEGIN\r\n");
    h_check("write_doc_a", h_write_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\fixtures\\doc_a_coils.txt", DOC_A));
    h_check("write_doc_b", h_write_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\fixtures\\doc_b_crates.txt", DOC_B));
    h_check("write_digest_note", h_write_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\fixtures\\digest_note.txt", DOC_D));

    gv3_bd_abstract_clear();
    rc = gv3_bd_abstract_ingest_file(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\fixtures\\doc_a_coils.txt", "doc_a");
    h_check("ingest_doc_a", rc == BD_ABS_OK);
    rc = gv3_bd_abstract_ingest_file(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\fixtures\\doc_b_crates.txt", "doc_b");
    h_check("ingest_doc_b", rc == BD_ABS_OK);
    h_check("two_docs_loaded", gv3_bd_abstract_docs() == 2);

    nfact = gv3_bd_abstract_count(BD_ABS_FACT);
    neq = gv3_bd_abstract_count(BD_ABS_EQUATION);
    nrule = gv3_bd_abstract_count(BD_ABS_RULE);
    nrel = gv3_bd_abstract_count(BD_ABS_RELATION);
    ncon = gv3_bd_abstract_count(BD_ABS_CONCEPT);
    h_puts("COUNTS fact=");
    h_putn((i64)nfact);
    h_puts(" equation=");
    h_putn((i64)neq);
    h_puts(" rule=");
    h_putn((i64)nrule);
    h_puts(" relation=");
    h_putn((i64)nrel);
    h_puts(" concept=");
    h_putn((i64)ncon);
    h_puts("\r\n");
    h_check("extracted_facts", nfact >= 3);
    h_check("extracted_equation", neq >= 1);
    h_check("extracted_rules", nrule >= 2);
    h_check("extracted_relations", nrel >= 2);
    h_check("extracted_concepts", ncon >= 2);
    h_check("found_coil_mass", gv3_bd_abstract_find(BD_ABS_FACT, "coil_mass", &it) == BD_ABS_OK && it.num == 3);
    h_check("found_coil_count", gv3_bd_abstract_find(BD_ABS_FACT, "coil_count", &it) == BD_ABS_OK && it.num == 4);
    h_check("found_equation", gv3_bd_abstract_find(BD_ABS_EQUATION, "crate_mass", &it) == BD_ABS_OK);

    rc = gv3_bd_abstract_compose_mask("crate_mass", 1u, ans, sizeof ans, &single);
    h_puts("SINGLE_DOC_A rc=");
    h_putn((i64)rc);
    h_puts("\r\n");
    h_check("single_doc_a_cannot_compose", rc != BD_ABS_OK);
    rc = gv3_bd_abstract_compose_mask("crate_mass", 2u, ans, sizeof ans, &single);
    h_puts("SINGLE_DOC_B rc=");
    h_putn((i64)rc);
    h_puts("\r\n");
    h_check("single_doc_b_cannot_compose", rc != BD_ABS_OK);

    rc = gv3_bd_abstract_compose("how many kilograms is crate_mass", ans, sizeof ans, &composed);
    h_puts("COMPOSE ");
    h_puts(ans);
    h_puts(" rc=");
    h_putn((i64)rc);
    h_puts(" used_docs=");
    h_putn((i64)gv3_bd_abstract_used_docs());
    h_puts("\r\n");
    h_check("bd_a07_compose_two_docs", rc == BD_ABS_OK && composed != 0 && gv3_bd_abstract_used_docs() >= 2);
    h_check("compose_verify_match", gv3_bd_abstract_verify("crate_mass", composed) == BD_ABS_OK);

    /* Independent check re-reads fixture files and recomputes the product. */
    h_check("reread_doc_a", h_read_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\fixtures\\doc_a_coils.txt", src_a, sizeof src_a, 0));
    h_check("reread_doc_b", h_read_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\fixtures\\doc_b_crates.txt", src_b, sizeof src_b, 0));
    h_check("independent_parse_mass", h_parse_after(src_a, "mass of", &mass) && mass == 3);
    h_check("independent_parse_count", h_parse_requires_count(src_b, &count) && count == 4);
    expected = mass * count;
    h_puts("INDEPENDENT expected=");
    h_putn(expected);
    h_puts(" observed=");
    h_putn(composed);
    h_puts("\r\n");
    h_check("independent_product_check", expected == 12 && composed == expected);
    h_check("rule_crate_under_40", composed > 0 && composed <= 40);

    /* Indexing / overlap retrieval is not learning. */
    h_check("knowledge_ingest_a", gv3_knowledge_ingest(src_a) == SEM_OK);
    h_check("knowledge_ingest_b", gv3_knowledge_ingest(src_b) == SEM_OK);
    know[0] = 0;
    rc = gv3_knowledge_ask("how many kilograms is crate_mass", know, sizeof know);
    h_puts("KNOWLEDGE_ASK rc=");
    h_putn((i64)rc);
    h_puts(" answer=");
    h_puts(know);
    h_puts("\r\n");
    h_check("indexing_is_not_learning", (rc != SEM_OK) || (!h_eq(know, "12") && !h_eq(know, "12 kilograms")));

    /* Reuse digest concept/rule extractors without replacing them. */
    gv_zero(&rec, sizeof rec);
    h_copy_field(rec.architecture, GD_ARCH, "fixturefam");
    h_copy_field(rec.family, GD_FAM, "fixturefam");
    h_copy_field(rec.tokenizer, GD_TOK, "none");
    rec.layers = 8;
    rec.heads = 4;
    rec.vocab = 256;
    rec.n_attn = 8;
    rec.n_ffn = 8;
    rec.n_norm = 8;
    rec.n_embed = 1;
    rec.embd = 32;
    rec.ctx = 128;
    h_copy_field(rec.quant, GD_QUANT, "F32");
    h_check("concept_extract_reuse", gv3_concept_extract(&rec, concepts, sizeof concepts, &cn) != 0 && h_contains(concepts, "concept layers"));
    h_check("rule_extract_reuse", gv3_rule_extract(&rec, rules, sizeof rules, &rln) != 0 && h_contains(rules, "rule stacked_layers"));

    /* GSR reuse: foundational multiply primitive, no infinite-knowledge claim. */
    h_check("gsr_init", gv3_gsr_init() == GSR_OK);
    h_check("gsr_lookup_mul", gv3_gsr_lookup_name("mul", &gr) == GSR_OK || gv3_gsr_lookup_name("times", &gr) == GSR_OK);
    h_check("gsr_not_infinite", gv3_gsr_infinite_knowledge_claimed() == 0);

    /* Anagenesis independent reconstruction of retained abstractions. */
    rc = gv3_bd_abstract_retain(retain, sizeof retain, &rn);
    h_check("retain_abstractions", rc == BD_ABS_OK && rn > 0);
    h_write_file("E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\retain.txt", retain);
    rc = gv3_anag_seal(retain, rn, sealed, sizeof sealed, &sn);
    h_check("anag_seal", rc == AR_OK);
    rc = gv3_anag_bind_mem(sealed, sn);
    h_check("anag_bind", rc == AR_OK);
    recon[0] = 0;
    rc = gv3_anag_ask("coil_mass coil_count crate_mass", recon, sizeof recon, &recn);
    h_puts("ANAG_RECON ");
    h_puts(recon);
    h_puts("\r\n");
    h_check("anag_recon", rc == AR_OK && h_contains(recon, "coil_mass") && h_contains(recon, "crate_mass"));
    h_check("anag_verify", gv3_anag_verify("coil_mass coil_count crate_mass", recon) == AR_OK);

    /* Teacher independence: native infer only, no runtime teacher fallback. */
    h_check("teacher_required_zero", gv3_bd_abstract_teacher_required() == 0);
    h_check("runtime_teacher_fallback_zero", gv3_bd_abstract_runtime_teacher_fallback() == 0);
    h_check("teacher_assist_not_runtime", gv3_bd_abstract_teacher_assist("answer crate_mass") == BD_ABS_INVALID);

    /* Persist verified abstractions in existing RAMF, then infer after reload. */
    DeleteFileW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\knowledge.ramf");
    DeleteFileW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\knowledge.ramf.bak");
    ramf = RAMF_Open(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\knowledge.ramf", 8, 1u << 20, &ramf_err);
    h_check("ramf_open", ramf != 0 && ramf_err == 0);
    if (ramf) {
        RAMF_SetActor(ramf, "bd08", "native-abstract");
        h_check("ramf_begin", RAMF_Begin(ramf) == 0);
        h_check("ramf_write_retain", RAMF_Write(ramf, "bd08.retain", retain, rn) == 0);
        h_check("ramf_commit", RAMF_Commit(ramf, &ramf_ver) == 0 && ramf_ver != 0);
        RAMF_Close(ramf);
        ramf = 0;
    } else {
        h_check("ramf_begin", 0);
        h_check("ramf_write_retain", 0);
        h_check("ramf_commit", 0);
    }

    ramf = RAMF_Open(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd08\\knowledge.ramf", 8, 1u << 20, &ramf_err);
    h_check("ramf_reopen", ramf != 0 && ramf_err == 0);
    ramfbuf[0] = 0;
    if (ramf) {
        h_check("ramf_read_retain", RAMF_Read(ramf, 0, "bd08.retain", ramfbuf, sizeof ramfbuf, &ramf_n) == 0 && ramf_n == rn);
        RAMF_Close(ramf);
        ramf = 0;
    } else
        h_check("ramf_read_retain", 0);
    if (ramf_n && ramf_n < sizeof ramfbuf)
        ramfbuf[ramf_n] = 0;
    h_check("reload_retain_native", gv3_bd_abstract_load_retain(ramfbuf) == BD_ABS_OK);
    ans[0] = 0;
    rc = gv3_bd_abstract_infer("crate_mass", ans, sizeof ans, &reloaded);
    h_puts("RELOAD_INFER ");
    h_puts(ans);
    h_puts("\r\n");
    h_check("reload_infer_no_teacher", rc == BD_ABS_OK && reloaded == expected && expected == 12);
    h_check("reload_independent_match", reloaded == mass * count);

    h_puts("GMG_PRESENT=1\r\n");
    h_puts("GMG_ISOLATED_CALL=NOT_RUN\r\n");
    h_puts("GMG_BLOCKER=isolated_link_requires_RAMF_CLI_compose_acquire_context\r\n");
    h_puts("TEACHER_DEPENDENCY=0\r\n");
    h_puts("RUNTIME_TEACHER_FALLBACK=0\r\n");
    h_puts("OPTIONAL_TEACHER_ACQUISITION_ONLY=1\r\n");
    h_puts("RETENTION=RAMF\r\n");
    h_puts("FABRIC_WIRED=0\r\n");

    h_puts("ITEM_DUMP\r\n");
    for (i = 0; i < gv3_bd_abstract_items(); i++) {
        if (gv3_bd_abstract_get(i, &it) != BD_ABS_OK)
            continue;
        h_putn((i64)it.kind);
        h_puts(" ");
        h_puts(it.src);
        h_puts(" ");
        h_puts(it.name);
        h_puts(" ");
        h_puts(it.value);
        h_puts("\r\n");
    }

    h_puts("PASS_COUNT=");
    h_putn((i64)g_pass);
    h_puts(" FAIL_COUNT=");
    h_putn((i64)g_fail);
    h_puts("\r\n");
    h_puts(g_fail ? "BD08_HARNESS FAIL\r\n" : "BD08_HARNESS PASS\r\n");
    h_puts("INDEXING_IS_NOT_LEARNING=1\r\n");
    h_puts("MIND_WIRED=0\r\n");
    h_puts("ISOLATED_PASS_IS_NOT_MIND_COMPLETION=1\r\n");
    h_puts("INTELLIGENCE_IMPROVEMENT_CLAIMED=0\r\n");

    if (g_log && g_log != INVALID_HANDLE_VALUE)
        CloseHandle(g_log);
    ExitProcess(g_fail ? 1u : 0u);
}
