/* Isolated Kernel32 harness for BD03 document ingestion. No CRT.
   Creates fixtures under E:\rawrxd_build_tmp\bigdaddyg2\bd03\fixtures.
   Does not read official eval datasets. Isolated PASS is not Mind completion. */
#include "gv3_bd_docs.h"

int _fltused = 0;
void *memset(void *d, int c, unsigned __int64 n);
void *memcpy(void *d, const void *s, unsigned __int64 n);
void *memmove(void *d, const void *s, unsigned __int64 n);
#pragma function(memset, memcpy, memmove)

void *memset(void *d, int c, unsigned __int64 n)
{
    unsigned char *p = (unsigned char *)d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}

void *memcpy(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    while (n--)
        *dd++ = *ss++;
    return d;
}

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

static HANDLE g_out;
static HANDLE g_rep;
static u32 g_fail;
static u32 g_pass;
static Gv3BdDoc g_doc;
static char g_log[24576];
static u32 g_logn;
static char g_chunk[4096];

void gv_putn(const char *s, u32 n)
{
    (void)s;
    (void)n;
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
        for (j = 0; j < nn && s[i + j] == n[j]; j++) {
        }
        if (j == nn)
            return 1;
    }
    return 0;
}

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

static void h_i32(int v)
{
    if (v < 0) {
        h_cat("-");
        h_u32((u32)(-v));
    } else
        h_u32((u32)v);
}

static void h_write(HANDLE h, const char *s, u32 n)
{
    DWORD w;
    if (!h || h == INVALID_HANDLE_VALUE || !s || !n)
        return;
    WriteFile(h, s, n, &w, 0);
}

static void h_emit(const char *s)
{
    u32 n = h_len(s);
    h_cat(s);
    h_write(g_out, s, n);
}

static void h_check(const char *name, int ok)
{
    h_emit(ok ? "PASS " : "FAIL ");
    h_emit(name);
    h_emit("\r\n");
    if (ok)
        g_pass++;
    else
        g_fail++;
}

static int h_mkdir(const wchar_t *p)
{
    if (CreateDirectoryW(p, 0) || GetLastError() == ERROR_ALREADY_EXISTS)
        return 1;
    return 0;
}

static int h_write_file(const wchar_t *path, const void *data, u32 n)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD w = 0;
    int ok;
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    ok = WriteFile(h, data, n, &w, 0) && w == n;
    return CloseHandle(h) && ok;
}

static int h_write_str(const wchar_t *path, const char *s)
{
    return h_write_file(path, s, h_len(s));
}

static u32 h_adler(const u8 *p, u32 n)
{
    u32 a = 1, b = 0, i;
    for (i = 0; i < n; i++) {
        a += p[i];
        if (a >= 65521u)
            a -= 65521u;
        b += a;
        if (b >= 65521u)
            b %= 65521u;
    }
    return (b << 16) | a;
}

static u32 h_zlib_store(const u8 *in, u32 n, u8 *out, u32 cap)
{
    u32 ad, nlen;
    if (n > 65535u || cap < n + 11u)
        return 0;
    out[0] = 0x78;
    out[1] = 0x01;
    out[2] = 0x01;
    out[3] = (u8)(n & 255u);
    out[4] = (u8)(n >> 8);
    nlen = n ^ 0xFFFFu;
    out[5] = (u8)(nlen & 255u);
    out[6] = (u8)(nlen >> 8);
    memcpy(out + 7, in, n);
    ad = h_adler(in, n);
    out[7 + n] = (u8)(ad >> 24);
    out[8 + n] = (u8)(ad >> 16);
    out[9 + n] = (u8)(ad >> 8);
    out[10 + n] = (u8)ad;
    return n + 11u;
}

static void h_path(wchar_t *d, const wchar_t *name)
{
    const wchar_t *root = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd03\\fixtures\\";
    u32 i = 0;
    while (root[i]) {
        d[i] = root[i];
        i++;
    }
    while (*name)
        d[i++] = *name++;
    d[i] = 0;
}

static int h_make_fixtures(void)
{
    wchar_t p[280];
    u8 pdf[1024], zbuf[256];
    const char *content = "BT /F1 12 Tf 72 720 Td (Hello Flate PDF) Tj ET\n";
    u32 zn, pn = 0, zn_len;
    char zlen_s[8];
    const char *pre, *mid, *post;
    if (!h_mkdir(L"E:\\rawrxd_build_tmp") || !h_mkdir(L"E:\\rawrxd_build_tmp\\bigdaddyg2") ||
        !h_mkdir(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd03") ||
        !h_mkdir(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd03\\fixtures"))
        return 0;
    h_path(p, L"note.txt");
    if (!h_write_str(p, "BD03 plain text fixture.\nSecond line.\n"))
        return 0;
    h_path(p, L"readme.md");
    if (!h_write_str(p, "# Title Here\n\nSee [docs](http://example.invalid/x).\n\n**bold** and `code`.\n"))
        return 0;
    h_path(p, L"table.csv");
    if (!h_write_str(p, "name,score\nalpha,3\n\"b,eta\",4\n"))
        return 0;
    h_path(p, L"table.tsv");
    if (!h_write_str(p, "k\tv\none\t1\n"))
        return 0;
    h_path(p, L"obj.json");
    if (!h_write_str(p, "{\"user\":{\"name\":\"ann\"},\"n\":2}\n"))
        return 0;
    h_path(p, L"rows.jsonl");
    if (!h_write_str(p, "{\"id\":1,\"v\":\"a\"}\n{\"id\":2,\"v\":\"b\"}\n"))
        return 0;
    h_path(p, L"page.xml");
    if (!h_write_str(p, "<doc><title>XmlTitle</title><p>Xml body &amp; more.</p></doc>\n"))
        return 0;
    h_path(p, L"page.html");
    if (!h_write_str(p, "<html><head><style>x{}</style></head><body><h1>HtmlTitle</h1><p>Html body.</p><script>no()</script></body></html>\n"))
        return 0;
    h_path(p, L"plain.pdf");
    if (!h_write_str(p,
                     "%PDF-1.4\n"
                     "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
                     "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
                     "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n"
                     "4 0 obj << /Length 41 >> stream\n"
                     "BT /F1 12 Tf 72 720 Td (Hello PDF) Tj ET\n"
                     "endstream\nendobj\n"
                     "trailer << /Root 1 0 R >>\n%%EOF\n"))
        return 0;
    zn = h_zlib_store((const u8 *)content, h_len(content), zbuf, sizeof zbuf);
    if (!zn)
        return 0;
    zn_len = 0;
    if (zn >= 100u)
        zlen_s[zn_len++] = (char)('0' + (zn / 100u));
    if (zn >= 10u)
        zlen_s[zn_len++] = (char)('0' + ((zn / 10u) % 10u));
    zlen_s[zn_len++] = (char)('0' + (zn % 10u));
    zlen_s[zn_len] = 0;
    pre = "%PDF-1.4\n"
          "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
          "4 0 obj << /Length ";
    mid = " /Filter /FlateDecode >> stream\n";
    post = "\nendstream\nendobj\ntrailer << /Root 1 0 R >>\n%%EOF\n";
    memcpy(pdf + pn, pre, h_len(pre));
    pn += h_len(pre);
    memcpy(pdf + pn, zlen_s, zn_len);
    pn += zn_len;
    memcpy(pdf + pn, mid, h_len(mid));
    pn += h_len(mid);
    memcpy(pdf + pn, zbuf, zn);
    pn += zn;
    memcpy(pdf + pn, post, h_len(post));
    pn += h_len(post);
    h_path(p, L"flate.pdf");
    if (!h_write_file(p, pdf, pn))
        return 0;
    h_path(p, L"locked.pdf");
    if (!h_write_str(p,
                     "%PDF-1.4\n1 0 obj << /Length 5 >> stream\nHello\nendstream\nendobj\n"
                     "trailer << /Root 1 0 R /Encrypt 9 0 R >>\n%%EOF\n"))
        return 0;
    h_path(p, L"lzw.pdf");
    if (!h_write_str(p,
                     "%PDF-1.4\n4 0 obj << /Length 5 /Filter /LZWDecode >> stream\nHello\nendstream\nendobj\n%%EOF\n"))
        return 0;
    h_path(p, L"pack.docx");
    if (!h_write_file(p, "PK\x03\x04not-a-real-docx", 18))
        return 0;
    h_path(p, L"model.bin");
    if (!h_write_file(p, "GGUF\0\0\0\0", 8))
        return 0;
    h_path(p, L"bad.json");
    if (!h_write_str(p, "{not json"))
        return 0;
    h_path(p, L".env");
    if (!h_write_str(p, "TOKEN=should-not-ingest\n"))
        return 0;
    h_path(p, L"credentials.txt");
    if (!h_write_str(p, "password=nope\n"))
        return 0;
    h_path(p, L"empty.txt");
    if (!h_write_file(p, "", 0))
        return 0;
    return 1;
}

static int h_oversize(void)
{
    wchar_t p[280];
    HANDLE h;
    DWORD w = 0;
    u32 left = BD_DOC_FILE_MAX + 1u;
    u32 i;
    for (i = 0; i < sizeof g_chunk; i++)
        g_chunk[i] = 'A';
    h_path(p, L"huge.txt");
    h = CreateFileW(p, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    while (left) {
        u32 n = left > sizeof g_chunk ? (u32)sizeof g_chunk : left;
        if (!WriteFile(h, g_chunk, n, &w, 0) || w != n) {
            CloseHandle(h);
            return 0;
        }
        left -= n;
    }
    return CloseHandle(h);
}

static void h_ingest_line(const char *label, int rc)
{
    h_emit(label);
    h_emit(" rc=");
    h_i32(rc);
    h_emit(" fmt=");
    h_emit(g_doc.format[0] ? g_doc.format : "-");
    h_emit(" bytes_out=");
    h_u32(g_doc.bytes_out);
    h_emit(" rec=");
    h_u32(g_doc.records);
    h_emit(" err=");
    h_emit(g_doc.err[0] ? g_doc.err : "-");
    h_emit("\r\n");
}

static u32 harness_run(void)
{
    wchar_t p[280];
    int rc;
    u32 fmt = 0;
    char hex[65];
    const wchar_t *missing = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd03\\fixtures\\missing.txt";
    const wchar_t *held = L"E:\\rawrxd_build_tmp\\frontier_parity\\datasets\\heldout.txt";

    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_rep = CreateFileW(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd03\\harness.log", GENERIC_WRITE, 0, 0,
                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    h_mkdir(L"E:\\rawrxd_build_tmp");
    h_mkdir(L"E:\\rawrxd_build_tmp\\bigdaddyg2");
    h_mkdir(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd03");
    h_emit("TASK_ID=BD03\r\nOWNER=BD03 Document ingestion\r\n");
    h_check("fixtures_created", h_make_fixtures() && h_oversize());

    h_path(p, L"note.txt");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("TEXT", rc);
    h_check("text_ok", rc == BD_DOC_OK && h_eq(g_doc.format, "text") &&
            h_contains(g_doc.text, "BD03 plain text fixture.") && g_doc.lines == 2);

    h_path(p, L"readme.md");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("MARKDOWN", rc);
    h_check("markdown_ok", rc == BD_DOC_OK && h_contains(g_doc.text, "Title Here") &&
            h_contains(g_doc.text, "See docs.") && h_contains(g_doc.text, "bold and code.") &&
            !h_contains(g_doc.text, "http://"));

    h_path(p, L"table.csv");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("CSV", rc);
    h_check("csv_ok", rc == BD_DOC_OK && g_doc.records == 3 && g_doc.fields == 2 &&
            h_contains(g_doc.text, "b,eta"));

    h_path(p, L"table.tsv");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("TSV", rc);
    h_check("tsv_ok", rc == BD_DOC_OK && g_doc.records == 2 && g_doc.fields == 2);

    h_path(p, L"obj.json");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("JSON", rc);
    h_check("json_ok", rc == BD_DOC_OK && h_contains(g_doc.text, "user.name=ann") &&
            h_contains(g_doc.text, "n=2"));

    h_path(p, L"rows.jsonl");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("JSONL", rc);
    h_check("jsonl_ok", rc == BD_DOC_OK && g_doc.records == 2 && h_contains(g_doc.text, "v=a") &&
            h_contains(g_doc.text, "v=b"));

    h_path(p, L"page.xml");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("XML", rc);
    h_check("xml_ok", rc == BD_DOC_OK && h_contains(g_doc.text, "XmlTitle") &&
            h_contains(g_doc.text, "Xml body & more."));

    h_path(p, L"page.html");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("HTML", rc);
    h_check("html_ok", rc == BD_DOC_OK && h_contains(g_doc.text, "HtmlTitle") &&
            h_contains(g_doc.text, "Html body.") && !h_contains(g_doc.text, "no()"));

    h_path(p, L"plain.pdf");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("PDF", rc);
    h_check("pdf_plain_ok", rc == BD_DOC_OK && h_contains(g_doc.text, "Hello PDF") && g_doc.pdf_streams >= 1);

    h_path(p, L"flate.pdf");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("PDF_FLATE", rc);
    h_check("pdf_flate_ok", rc == BD_DOC_OK && h_contains(g_doc.text, "Hello Flate PDF") && g_doc.pdf_flate >= 1);

    h_path(p, L"locked.pdf");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("PDF_ENCRYPT", rc);
    h_check("pdf_encrypt_closed", rc == BD_DOC_UNSUPPORTED);

    h_path(p, L"lzw.pdf");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("PDF_LZW", rc);
    h_check("pdf_lzw_closed", rc == BD_DOC_UNSUPPORTED);

    h_path(p, L"pack.docx");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("DOCX", rc);
    h_check("docx_closed", rc == BD_DOC_UNSUPPORTED);

    h_path(p, L"model.bin");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("GGUF", rc);
    h_check("gguf_closed", rc == BD_DOC_UNSUPPORTED);

    h_path(p, L"bad.json");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("BAD_JSON", rc);
    h_check("bad_json_closed", rc == BD_DOC_CORRUPT);

    h_path(p, L".env");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("ENV", rc);
    h_check("env_denied", rc == BD_DOC_DENIED);

    h_path(p, L"credentials.txt");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("CREDENTIALS", rc);
    h_check("credentials_denied", rc == BD_DOC_DENIED);

    rc = gv3_bd_docs_ingest(held, &g_doc);
    h_ingest_line("HELDOUT", rc);
    h_check("heldout_denied", rc == BD_DOC_DENIED);

    rc = gv3_bd_docs_ingest(missing, &g_doc);
    h_ingest_line("MISSING", rc);
    h_check("missing_io", rc == BD_DOC_IO);

    h_path(p, L"empty.txt");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("EMPTY", rc);
    h_check("empty_closed", rc == BD_DOC_EMPTY);

    h_path(p, L"huge.txt");
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_ingest_line("HUGE", rc);
    h_check("oversize_capacity", rc == BD_DOC_CAPACITY);

    h_path(p, L"note.txt");
    rc = gv3_bd_docs_classify(p, &fmt);
    h_check("classify_text", rc == BD_DOC_OK && fmt == BD_DOC_FMT_TEXT);
    h_check("hash_file", gv3_bd_docs_hash_file(p, hex) && h_len(hex) == 64);
    rc = gv3_bd_docs_ingest(p, &g_doc);
    h_check("repeat_digest", rc == BD_DOC_OK && h_eq(g_doc.source_digest, hex));

    h_emit("PASS_COUNT=");
    h_u32(g_pass);
    h_emit(" FAIL_COUNT=");
    h_u32(g_fail);
    h_emit("\r\n");
    h_emit(g_fail ? "BD03_DOCS_HARNESS FAIL\r\n" : "BD03_DOCS_HARNESS PASS\r\n");
    if (g_rep && g_rep != INVALID_HANDLE_VALUE) {
        h_write(g_rep, g_log, g_logn);
        CloseHandle(g_rep);
    }
    return g_fail ? 1u : 0u;
}

void mainCRTStartup(void)
{
    ExitProcess(harness_run());
}
