/* Isolated Kernel32 BD05 GGUF metadata harness. No CRT.
   Independently checks extracted architecture and tokenizer fields against
   fixture constants and previously walked tiny local GGUF files.
   Does not ingest weights. Does not treat metadata as acquired intelligence.
   Behavioral evidence remains NOT_RUN.
*/
#include "gv3_bd_model.h"

int _fltused = 0;

static HANDLE g_out;
static HANDLE g_rep;
static gv3_bd_u32 g_fail;
static gv3_bd_u32 g_pass;
static Gv3BdModel g_synth;
static Gv3BdModel g_mini;
static Gv3BdModel g_mock;
static Gv3BdModel g_a05;
static Gv3BdModel g_again;
static Gv3BdBehaviorEvidence g_ev;

static const wchar_t *OUT_DIR = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd05";
static const wchar_t *SYNTH_PATH = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd05\\synth_bd05.gguf";
static const wchar_t *MINI_PATH = L"F:\\rawrxd\\generated\\test_mini.restored.gguf";
static const wchar_t *MOCK_PATH = L"F:\\rawrxd\\test_mock.gguf";
static const wchar_t *A05_PATH = L"F:\\rawrxd\\a05_src.gguf";
static const wchar_t *BAD_MAGIC = L"F:\\rawrxd\\model.gguf";
static const wchar_t *TRUNC_PATH = L"F:\\rawrxd\\dummy.gguf";
static const wchar_t *BAD_TYPE = L"F:\\rawrxd\\test_min2.gguf";
static const wchar_t *BAD_KV = L"F:\\rawrxd\\test_min_model.gguf";
static const wchar_t *RECEIPT_PATH = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd05\\RECEIPT.txt";
static const wchar_t *LOG_PATH = L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd05\\harness.log";

static gv3_bd_u32 h_len(const char *s)
{
    gv3_bd_u32 n = 0;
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
}

static void h_puts(const char *s)
{
    h_write(g_out, s);
    h_write(g_rep, s);
}

static void h_putn(gv3_bd_i64 v)
{
    char t[24];
    gv3_bd_u32 i = 24;
    gv3_bd_u64 x;
    DWORD w;
    if (v < 0) {
        h_puts("-");
        x = (gv3_bd_u64)(-v);
    } else
        x = (gv3_bd_u64)v;
    t[--i] = 0;
    if (!x)
        t[--i] = '0';
    else {
        while (x) {
            t[--i] = (char)('0' + (x % 10ull));
            x /= 10ull;
        }
    }
    if (g_out && g_out != INVALID_HANDLE_VALUE)
        WriteFile(g_out, t + i, h_len(t + i), &w, 0);
    if (g_rep && g_rep != INVALID_HANDLE_VALUE)
        WriteFile(g_rep, t + i, h_len(t + i), &w, 0);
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

static int h_wr(HANDLE h, const void *p, DWORD n)
{
    DWORD w = 0;
    return WriteFile(h, p, n, &w, 0) && w == n;
}

static int h_wr_u32(HANDLE h, gv3_bd_u32 v)
{
    return h_wr(h, &v, 4);
}

static int h_wr_u64(HANDLE h, gv3_bd_u64 v)
{
    return h_wr(h, &v, 8);
}

static int h_wr_str(HANDLE h, const char *s)
{
    gv3_bd_u64 n = h_len(s);
    return h_wr_u64(h, n) && (!n || h_wr(h, s, (DWORD)n));
}

static int h_wr_kv_str(HANDLE h, const char *k, const char *v)
{
    return h_wr_str(h, k) && h_wr_u32(h, 8) && h_wr_str(h, v);
}

static int h_wr_kv_u32(HANDLE h, const char *k, gv3_bd_u32 v)
{
    return h_wr_str(h, k) && h_wr_u32(h, 4) && h_wr_u32(h, v);
}

static int h_write_synth(const wchar_t *path)
{
    HANDLE h;
    gv3_bd_u32 i;
    gv3_bd_u64 off = 0;
    LARGE_INTEGER z, cur;
    const char *toks[4] = { "<unk>", "<s>", "</s>", "hello" };
    float v;

    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!h_wr(h, "GGUF", 4) || !h_wr_u32(h, 3) || !h_wr_u64(h, 1) || !h_wr_u64(h, 16)) {
        CloseHandle(h);
        return 0;
    }
    if (!h_wr_kv_str(h, "general.architecture", "llama") ||
        !h_wr_kv_str(h, "general.name", "bd05-synth") ||
        !h_wr_kv_u32(h, "general.alignment", 32) ||
        !h_wr_kv_u32(h, "general.file_type", 0) ||
        !h_wr_kv_u32(h, "llama.block_count", 2) ||
        !h_wr_kv_u32(h, "llama.embedding_length", 16) ||
        !h_wr_kv_u32(h, "llama.attention.head_count", 4) ||
        !h_wr_kv_u32(h, "llama.attention.head_count_kv", 2) ||
        !h_wr_kv_u32(h, "llama.context_length", 128) ||
        !h_wr_kv_u32(h, "llama.feed_forward_length", 32) ||
        !h_wr_kv_str(h, "tokenizer.ggml.model", "gpt2") ||
        !h_wr_kv_str(h, "tokenizer.ggml.pre", "gpt2") ||
        !h_wr_str(h, "tokenizer.ggml.tokens") || !h_wr_u32(h, 9) ||
        !h_wr_u32(h, 8) || !h_wr_u64(h, 4)) {
        CloseHandle(h);
        return 0;
    }
    for (i = 0; i < 4; i++) {
        if (!h_wr_str(h, toks[i])) {
            CloseHandle(h);
            return 0;
        }
    }
    if (!h_wr_kv_u32(h, "tokenizer.ggml.bos_token_id", 1) ||
        !h_wr_kv_u32(h, "tokenizer.ggml.eos_token_id", 2) ||
        !h_wr_kv_u32(h, "tokenizer.ggml.unknown_token_id", 0)) {
        CloseHandle(h);
        return 0;
    }
    if (!h_wr_str(h, "token_embd.weight") || !h_wr_u32(h, 2) ||
        !h_wr_u64(h, 16) || !h_wr_u64(h, 4) || !h_wr_u32(h, 0) || !h_wr_u64(h, 0)) {
        CloseHandle(h);
        return 0;
    }
    z.QuadPart = 0;
    if (!SetFilePointerEx(h, z, &cur, FILE_CURRENT)) {
        CloseHandle(h);
        return 0;
    }
    off = (gv3_bd_u64)cur.QuadPart;
    while (off % 32ull) {
        gv3_bd_u8 zbyte = 0;
        if (!h_wr(h, &zbyte, 1)) {
            CloseHandle(h);
            return 0;
        }
        off++;
    }
    for (i = 0; i < 64; i++) {
        v = (float)i * 0.01f;
        if (!h_wr(h, &v, 4)) {
            CloseHandle(h);
            return 0;
        }
    }
    CloseHandle(h);
    return 1;
}

static void h_ensure_dir(void)
{
    CreateDirectoryW(L"E:\\rawrxd_build_tmp", 0);
    CreateDirectoryW(L"E:\\rawrxd_build_tmp\\bigdaddyg2", 0);
    CreateDirectoryW(OUT_DIR, 0);
}

void gv3_bd_model_entry(void)
{
    int rc;
    char rec[2048];
    gv3_bd_u32 rn;
    DWORD w;

    h_ensure_dir();
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_rep = CreateFileW(LOG_PATH, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, 0);

    h_puts("BD05 GGUF METADATA HARNESS\r\n");
    h_puts("GGUF_WEIGHT_INGESTION_IS_NOT_INTELLIGENCE=1\r\n");
    h_puts("BEHAVIORAL_EVIDENCE=NOT_RUN\r\n");

    h_check("fail_closed_null", gv3_bd_model_extract(0, &g_synth) == GV3_BD_INVALID);
    h_check("fail_closed_null_out", gv3_bd_model_extract(SYNTH_PATH, 0) == GV3_BD_INVALID);
    h_check("fail_closed_missing",
            gv3_bd_model_extract(L"E:\\rawrxd_build_tmp\\bigdaddyg2\\bd05\\missing.gguf", &g_synth) ==
                GV3_BD_IO);
    h_check("fail_closed_bad_magic", gv3_bd_model_extract(BAD_MAGIC, &g_synth) == GV3_BD_CORRUPT);
    h_check("fail_closed_truncated", gv3_bd_model_extract(TRUNC_PATH, &g_synth) == GV3_BD_CORRUPT);
    h_check("fail_closed_bad_type_encoding", gv3_bd_model_extract(BAD_TYPE, &g_synth) == GV3_BD_CORRUPT);
    h_check("fail_closed_kv_mismatch", gv3_bd_model_extract(BAD_KV, &g_synth) == GV3_BD_CORRUPT);

    h_check("synth_written", h_write_synth(SYNTH_PATH));
    rc = gv3_bd_model_extract(SYNTH_PATH, &g_synth);
    h_puts("SYNTH_RC=");
    h_putn(rc);
    h_puts(" ARCH=");
    h_puts(g_synth.architecture);
    h_puts(" TOK=");
    h_puts(g_synth.tokenizer);
    h_puts("\r\n");
    h_check("synth_extract_ok", rc == GV3_BD_OK);
    h_check("synth_version", g_synth.version == 3);
    h_check("synth_arch_llama", h_eq(g_synth.architecture, "llama"));
    h_check("synth_name", h_eq(g_synth.model_name, "bd05-synth"));
    h_check("synth_tokenizer_gpt2", h_eq(g_synth.tokenizer, "gpt2"));
    h_check("synth_tokenizer_pre", h_eq(g_synth.tokenizer_pre, "gpt2"));
    h_check("synth_tokens_4", g_synth.token_count == 4 && g_synth.vocab == 4);
    h_check("synth_bos_eos_unk", g_synth.has_bos && g_synth.bos_id == 1 && g_synth.has_eos &&
                                    g_synth.eos_id == 2 && g_synth.has_unk && g_synth.unk_id == 0);
    h_check("synth_layers_heads", g_synth.layers == 2 && g_synth.heads == 4 && g_synth.kv_heads == 2);
    h_check("synth_embd_ctx_ffn", g_synth.embd == 16 && g_synth.ctx == 128 && g_synth.ffn == 32);
    h_check("synth_tensor", g_synth.tensors == 1 && g_synth.kept == 1 &&
                                h_eq(g_synth.tensor[0].name, "token_embd.weight") &&
                                g_synth.tensor[0].nd == 2 && g_synth.tensor[0].ne[0] == 16 &&
                                g_synth.tensor[0].ne[1] == 4 && g_synth.tensor[0].typ == 0);
    h_check("synth_header_only", g_synth.header_only == 1 && g_synth.weights_loaded == 0);
    h_check("synth_not_intelligence", g_synth.intelligence_acquired == 0);
    h_check("synth_behavior_not_run", g_synth.behavioral_evidence == GV3_BD_BEHAVIOR_NOT_RUN);
    h_check("synth_quant_f32", h_eq(g_synth.quant, "F32"));

    rc = gv3_bd_model_extract(MINI_PATH, &g_mini);
    h_puts("MINI_RC=");
    h_putn(rc);
    h_puts(" ARCH=");
    h_puts(g_mini.architecture);
    h_puts(" TOK=");
    h_puts(g_mini.tokenizer);
    h_puts(" LAYERS=");
    h_putn(g_mini.layers);
    h_puts(" HEADS=");
    h_putn(g_mini.heads);
    h_puts(" EMBD=");
    h_putn(g_mini.embd);
    h_puts(" CTX=");
    h_putn(g_mini.ctx);
    h_puts(" TABLE_END=");
    h_putn((gv3_bd_i64)g_mini.table_end);
    h_puts("\r\n");
    h_check("mini_extract_ok", rc == GV3_BD_OK);
    h_check("mini_bytes_16992", g_mini.bytes == 16992);
    h_check("mini_kv_11_tensors_2", g_mini.kv == 11 && g_mini.tensors == 2);
    h_check("mini_arch_llama", h_eq(g_mini.architecture, "llama"));
    h_check("mini_tokenizer_model_llama", h_eq(g_mini.tokenizer, "llama"));
    h_check("mini_tokenizer_model_type_2", g_mini.tokenizer_model_type == 2);
    h_check("mini_u64_hparams", g_mini.alignment == 32 && g_mini.layers == 1 && g_mini.embd == 32 &&
                                    g_mini.ffn == 64 && g_mini.ctx == 256 && g_mini.heads == 4 &&
                                    g_mini.kv_heads == 4);
    h_check("mini_tensor0", h_eq(g_mini.tensor[0].name, "token_embd.weight") &&
                                g_mini.tensor[0].ne[0] == 32 && g_mini.tensor[0].ne[1] == 64 &&
                                g_mini.tensor[0].typ == 0 && g_mini.tensor[0].offset == 0);
    h_check("mini_tensor1", h_eq(g_mini.tensor[1].name, "output.weight") &&
                                g_mini.tensor[1].ne[0] == 64 && g_mini.tensor[1].ne[1] == 32 &&
                                g_mini.tensor[1].typ == 0 && g_mini.tensor[1].offset == 8192);
    h_check("mini_table_end_577", g_mini.table_end == 577 && g_mini.data_offset == 608);
    h_check("mini_header_only", g_mini.header_only == 1 && g_mini.weights_loaded == 0 &&
                                    g_mini.intelligence_acquired == 0);
    h_check("mini_behavior_not_run", g_mini.behavioral_evidence == GV3_BD_BEHAVIOR_NOT_RUN);

    rc = gv3_bd_model_extract(MOCK_PATH, &g_mock);
    h_puts("MOCK_RC=");
    h_putn(rc);
    h_puts(" ARCH=");
    h_puts(g_mock.architecture);
    h_puts(" VOCAB=");
    h_putn(g_mock.vocab);
    h_puts(" EMBD=");
    h_putn(g_mock.embd);
    h_puts(" LAYERS=");
    h_putn(g_mock.layers);
    h_puts(" HEADS=");
    h_putn(g_mock.heads);
    h_puts(" TABLE_END=");
    h_putn((gv3_bd_i64)g_mock.table_end);
    h_puts("\r\n");
    h_check("mock_extract_ok", rc == GV3_BD_OK);
    h_check("mock_bytes_4352", g_mock.bytes == 4352);
    h_check("mock_arch_llama", h_eq(g_mock.architecture, "llama"));
    h_check("mock_hf_hparams", g_mock.vocab == 32000 && g_mock.embd == 4096 && g_mock.layers == 32 &&
                                   g_mock.heads == 32);
    h_check("mock_tensors", g_mock.tensors == 2 && h_eq(g_mock.tensor[0].name, "token_embeddings") &&
                                g_mock.tensor[0].ne[0] == 32000 && g_mock.tensor[0].ne[1] == 4096 &&
                                h_eq(g_mock.tensor[1].name, "output_weight") &&
                                g_mock.tensor[1].offset == 524288000ull);
    h_check("mock_table_end_323", g_mock.table_end == 323);
    h_check("mock_no_tokenizer_key", g_mock.tokenizer[0] == 0);
    h_check("mock_not_intelligence", g_mock.weights_loaded == 0 && g_mock.intelligence_acquired == 0);

    rc = gv3_bd_model_extract(A05_PATH, &g_a05);
    h_check("a05_extract_ok", rc == GV3_BD_OK);
    h_check("a05_no_arch", g_a05.architecture[0] == 0 && g_a05.architecture_extracted == 0);
    h_check("a05_tensors_4", g_a05.tensors == 4 && g_a05.kv == 1 && g_a05.alignment == 32);
    h_check("a05_tensor_names", h_eq(g_a05.tensor[0].name, "blk.0.ffn_up.weight") &&
                                    g_a05.tensor[0].typ == 30 &&
                                    h_eq(g_a05.tensor[1].name, "blk.0.ffn_down.weight") &&
                                    g_a05.tensor[1].typ == 12 && g_a05.tensor[1].offset == 1024);
    h_check("a05_table_end_290", g_a05.table_end == 290);
    h_check("a05_not_intelligence", g_a05.intelligence_acquired == 0 && g_a05.weights_loaded == 0);

    rc = gv3_bd_model_extract(MINI_PATH, &g_again);
    h_check("repeat_extract_stable",
            rc == GV3_BD_OK && g_again.table_end == g_mini.table_end &&
                g_again.layers == g_mini.layers && h_eq(g_again.architecture, g_mini.architecture) &&
                h_eq(g_again.tokenizer, g_mini.tokenizer));

    g_ev.independently_validated = 0;
    g_ev.observed_layers = 1;
    g_ev.observed_heads = 4;
    g_ev.source[0] = 'x';
    g_ev.source[1] = 0;
    h_check("behavior_unvalidated_stays_not_run",
            gv3_bd_model_apply_behavior(&g_mini, &g_ev) == GV3_BD_OK &&
                g_mini.behavioral_evidence == GV3_BD_BEHAVIOR_NOT_RUN &&
                g_mini.intelligence_acquired == 0);
    h_check("behavior_null_evidence_not_run",
            gv3_bd_model_apply_behavior(&g_mini, 0) == GV3_BD_OK &&
                g_mini.behavioral_evidence == GV3_BD_BEHAVIOR_NOT_RUN);

    rn = gv3_bd_model_receipt(&g_synth, rec, sizeof rec);
    h_check("synth_receipt_nonempty", rn > 0);
    h_check("synth_receipt_not_intelligence",
            rec[0] && g_synth.intelligence_acquired == 0);

    h_puts("PASS_COUNT=");
    h_putn((gv3_bd_i64)g_pass);
    h_puts(" FAIL_COUNT=");
    h_putn((gv3_bd_i64)g_fail);
    h_puts("\r\n");
    h_puts(g_fail ? "BD05_HARNESS FAIL\r\n" : "BD05_HARNESS PASS\r\n");
    h_puts("BEHAVIORAL_EVIDENCE=NOT_RUN\r\n");
    h_puts("GGUF_WEIGHT_INGESTION_IS_NOT_INTELLIGENCE=1\r\n");
    h_puts("PROMOTE=0\r\nCERTIFIED=0\r\nRELEASE=HELD\r\n");

    {
        HANDLE rh = CreateFileW(RECEIPT_PATH, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, 0);
        char line[256];
        gv3_bd_u32 n = 0;
        if (rh != INVALID_HANDLE_VALUE) {
            const char *hdr =
                "TASK_ID=BD05\r\n"
                "OWNER=BD05 Model intelligence\r\n"
                "ROLE=BACKGROUND_WORKER\r\n"
                "REPO=F:\\rawrxd\r\n"
                "BRANCH=codex/genesis-native-push\r\n"
                "HEAD=80226b7fdbdbe1c4a868308617a2c31d29a22e40\r\n"
                "MOTD_ACK=1\r\n"
                "GGUF_WEIGHT_INGESTION_IS_NOT_INTELLIGENCE=1\r\n"
                "BEHAVIORAL_EVIDENCE=NOT_RUN\r\n"
                "WEIGHTS_LOADED=0\r\n"
                "INTELLIGENCE_ACQUIRED=0\r\n"
                "HEADER_ONLY=1\r\n";
            WriteFile(rh, hdr, h_len(hdr), &w, 0);
            WriteFile(rh, "HARNESS_RESULT=", 15, &w, 0);
            WriteFile(rh, g_fail ? "FAIL\r\n" : "PASS\r\n", g_fail ? 6 : 6, &w, 0);
            WriteFile(rh, "PASS_COUNT=", 11, &w, 0);
            n = 0;
            {
                char t[12];
                gv3_bd_u32 v = g_pass, i = 11;
                t[11] = 0;
                if (!v)
                    t[--i] = '0';
                else
                    while (v) {
                        t[--i] = (char)('0' + (v % 10u));
                        v /= 10u;
                    }
                WriteFile(rh, t + i, h_len(t + i), &w, 0);
            }
            WriteFile(rh, "\r\nFAIL_COUNT=", 13, &w, 0);
            {
                char t[12];
                gv3_bd_u32 v = g_fail, i = 11;
                t[11] = 0;
                if (!v)
                    t[--i] = '0';
                else
                    while (v) {
                        t[--i] = (char)('0' + (v % 10u));
                        v /= 10u;
                    }
                WriteFile(rh, t + i, h_len(t + i), &w, 0);
            }
            WriteFile(rh, "\r\n", 2, &w, 0);
            WriteFile(rh, "SYNTH_ARCHITECTURE=", 19, &w, 0);
            WriteFile(rh, g_synth.architecture, h_len(g_synth.architecture), &w, 0);
            WriteFile(rh, "\r\nSYNTH_TOKENIZER=", 18, &w, 0);
            WriteFile(rh, g_synth.tokenizer, h_len(g_synth.tokenizer), &w, 0);
            WriteFile(rh, "\r\nMINI_ARCHITECTURE=", 20, &w, 0);
            WriteFile(rh, g_mini.architecture, h_len(g_mini.architecture), &w, 0);
            WriteFile(rh, "\r\nMINI_TOKENIZER=", 17, &w, 0);
            WriteFile(rh, g_mini.tokenizer, h_len(g_mini.tokenizer), &w, 0);
            WriteFile(rh, "\r\nMOCK_ARCHITECTURE=", 20, &w, 0);
            WriteFile(rh, g_mock.architecture, h_len(g_mock.architecture), &w, 0);
            WriteFile(rh, "\r\n", 2, &w, 0);
            rn = gv3_bd_model_receipt(&g_mini, rec, sizeof rec);
            if (rn)
                WriteFile(rh, rec, rn, &w, 0);
            {
                const char *tail =
                    "MIND_WIRING=NOT_RUN\r\n"
                    "CMAKE_WIRING=NOT_RUN\r\n"
                    "OLLAMA=NOT_USED\r\n"
                    "CLOUD_INFERENCE=NOT_USED\r\n"
                    "COMMIT=0\r\nPUSH=0\r\nPROMOTE=0\r\nCERTIFIED=0\r\nRELEASE=HELD\r\n"
                    "CREDIT_SPEND_AUTHORIZED=0\r\n";
                WriteFile(rh, tail, h_len(tail), &w, 0);
            }
            CloseHandle(rh);
        }
        (void)line;
        (void)n;
    }

    if (g_rep && g_rep != INVALID_HANDLE_VALUE)
        CloseHandle(g_rep);
    ExitProcess(g_fail ? 1u : 0u);
}
