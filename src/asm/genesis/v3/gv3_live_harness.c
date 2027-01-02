/* Isolated Kernel32 Genesis Live harness. No CRT. */
#include "gv3_live.h"
#include "gv3_session_state.h"

static u32 g_fail;
static char g_log[8192];
static u32 g_logn;

static void h_cat(const char *s)
{
    while (s && *s && g_logn + 1 < sizeof g_log)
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

static int h_same(const u8 *a, const u8 *b, u32 n)
{
    u32 i;
    if (!a || !b)
        return 0;
    for (i = 0; i < n; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static int wav_pcm(const u8 *wav, u32 n, i16 *pcm, u32 cap, u32 *out_n)
{
    u32 samples, i;
    if (!wav || n < 44 || !pcm || !out_n)
        return 0;
    samples = (n - 44u) / 2u;
    if (!samples || samples > cap)
        return 0;
    for (i = 0; i < samples; i++)
        pcm[i] = (i16)(wav[44 + i * 2] | ((u32)wav[45 + i * 2] << 8));
    *out_n = samples;
    return 1;
}

static int speak_pcm(const char *text, i16 *pcm, u32 cap, u32 *n, u8 *wav)
{
    u32 wn = 0;
    if (!wav || !gv3_wav_speak(text, wav, GV3_LIVE_WAV_CAP, &wn))
        return 0;
    return wav_pcm(wav, wn, pcm, cap, n);
}

static void feed_all(Gv3Live *s, const i16 *pcm, u32 n)
{
    u32 off = 0, take;
    while (off < n) {
        take = n - off;
        if (take > 160)
            take = 160;
        gv3_live_feed_pcm(s, pcm + off, take, GV3_LIVE_RATE);
        off += take;
    }
}

static void write_evidence(void)
{
    HANDLE h;
    DWORD w = 0;
    const char *path = "E:\\rawrxd_build_tmp\\wave1\\w1d_live\\kernel32_harness.txt";
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return;
    WriteFile(h, g_log, g_logn, &w, 0);
    CloseHandle(h);
}

void gv3_live_harness_entry(void)
{
    Gv3Live *s;
    Gv3LiveSpeech *sp;
    i16 *pcm;
    i16 silence[160];
    u32 n = 0, i, mod = 0, feat_a[8], feat_b[8], dist = 0;
    u8 *expect;
    u32 expect_n = 0;
    char user[GV3_LIVE_TEXT], reply[GV3_LIVE_TEXT], rec[64];
    const char *persist = "E:\\rawrxd_build_tmp\\wave1\\w1d_live\\session.live";
    int rc;

    g_fail = 0;
    g_logn = 0;
    g_log[0] = 0;
    h_line("HARNESS", "gv3_live");
    h_line("ENGINE", "same-genesis-live-adapter");
    h_line("ASR", "template-feat8-not-general-asr");
    h_line("TTS", "gv3_wav_speak-from-current-reply");

    s = (Gv3Live *)gv_alloc(sizeof(Gv3Live));
    sp = (Gv3LiveSpeech *)gv_alloc(sizeof(Gv3LiveSpeech));
    pcm = (i16 *)gv_alloc((u64)GV3_LIVE_PCM_MAX * 2u);
    expect = (u8 *)gv_alloc(GV3_LIVE_WAV_CAP);
    if (!s || !sp || !pcm || !expect) {
        h_fail("oom");
        write_evidence();
        ExitProcess(2);
    }
    gv_zero(silence, sizeof silence);
    DeleteFileA(persist);

    gv3_live_asr_clear();
    if (gv3_live_asr_teach_word("alpha") != GV3_LIVE_OK) h_fail("teach-alpha");
    if (gv3_live_asr_teach_word("bravo") != GV3_LIVE_OK) h_fail("teach-bravo");
    if (gv3_live_asr_teach_word("recall") != GV3_LIVE_OK) h_fail("teach-recall");
    if (gv3_live_asr_teach_word("charlie") != GV3_LIVE_OK) h_fail("teach-charlie");
    h_kv("TEMPLATES", gv3_live_asr_templates());

    if (gv3_live_init(s, 0, persist) != GV3_LIVE_OK) {
        h_fail("init");
        write_evidence();
        ExitProcess(2);
    }

    rc = gv3_live_typed(s, "alpha", GV3_LIVE_REPLY_BOTH);
    if (rc != GV3_LIVE_OK) h_fail("typed-alpha");
    if (gv3_live_turns(s) != 1) h_fail("turns-1");
    if (gv3_live_last_mod(s) != GV3_LIVE_MOD_TYPED) h_fail("mod-typed");
    gv3_live_last_user(s, user, sizeof user);
    gv3_live_last_reply(s, reply, sizeof reply);
    h_line("TURN1_USER", user);
    h_line("TURN1_REPLY", reply);
    if (!gv_eq(user, "alpha")) h_fail("user-alpha");
    if (!h_contains(reply, "user=alpha")) h_fail("reply-alpha");
    if (!gv3_live_speech_busy(s)) h_fail("speech-busy-1");
    if (gv3_live_speech_take(s, sp) != GV3_LIVE_OK) h_fail("take-1");
    if (!gv_eq(sp->text, reply)) h_fail("speech-text-mismatch");
    if (!gv3_wav_speak(reply, expect, GV3_LIVE_WAV_CAP, &expect_n) || expect_n != sp->wav_n) h_fail("speak-expect-1");
    if (!h_same(expect, sp->wav, expect_n)) h_fail("synth-not-from-current-reply");
    if (gv3_live_synth_measure(sp->wav, sp->wav_n, feat_a) != GV3_LIVE_OK) h_fail("measure-1");
    gv3_live_speech_advance(s, 1u << 20);
    if (gv3_live_speech_busy(s)) h_fail("speech-still-busy");

    if (!speak_pcm("bravo", pcm, GV3_LIVE_PCM_MAX, &n, expect)) h_fail("speak-bravo");
    gv3_live_listen(s);
    feed_all(s, pcm, n);
    for (i = 0; i < 20; i++)
        gv3_live_feed_pcm(s, silence, 160, GV3_LIVE_RATE);
    if (gv3_live_turns(s) < 2) {
        rc = gv3_live_end_utterance(s, GV3_LIVE_REPLY_BOTH);
        if (rc != GV3_LIVE_OK) h_fail("spoken-bravo");
    }
    if (gv3_live_turns(s) != 2) h_fail("turns-2");
    if (gv3_live_last_mod(s) != GV3_LIVE_MOD_SPOKEN) h_fail("mod-spoken");
    gv3_live_last_user(s, user, sizeof user);
    gv3_live_last_reply(s, reply, sizeof reply);
    h_line("TURN2_USER", user);
    h_line("TURN2_REPLY", reply);
    if (!gv_eq(user, "bravo")) h_fail("user-bravo");
    if (!h_contains(reply, "user=bravo")) h_fail("reply-bravo");
    if (!h_contains(reply, "prior=alpha")) h_fail("persist-across-modality");
    if (gv3_live_speech_take(s, sp) != GV3_LIVE_OK) h_fail("take-2");
    if (!gv3_wav_speak(reply, expect, GV3_LIVE_WAV_CAP, &expect_n) || expect_n != sp->wav_n) h_fail("speak-expect-2");
    if (!h_same(expect, sp->wav, expect_n)) h_fail("synth-bravo-mismatch");
    if (gv3_live_synth_measure(sp->wav, sp->wav_n, feat_b) != GV3_LIVE_OK) h_fail("measure-2");
    if (feat_a[0] == feat_b[0] && feat_a[1] == feat_b[1] && feat_a[2] == feat_b[2] && feat_a[3] == feat_b[3])
        h_fail("reply-wav-not-text-dependent");

    /* Interruption by typing invalidates in-flight speech. */
    if (!gv3_live_speech_busy(s)) {
        gv3_live_typed(s, "alpha", GV3_LIVE_REPLY_SPOKEN);
    }
    if (!gv3_live_speech_busy(s)) h_fail("need-inflight");
    rc = gv3_live_interrupt_typed(s, "charlie", GV3_LIVE_REPLY_WRITTEN);
    if (rc != GV3_LIVE_OK) h_fail("interrupt-typed");
    if (gv3_live_speech_busy(s)) h_fail("interrupt-typed-still-busy");
    if (gv3_live_speech_take(s, sp) != GV3_LIVE_INTERRUPT) h_fail("take-after-typed-interrupt");
    gv3_live_last_user(s, user, sizeof user);
    if (!gv_eq(user, "charlie")) h_fail("after-interrupt-charlie");

    /* Interruption by speech invalidates in-flight speech. */
    rc = gv3_live_typed(s, "alpha", GV3_LIVE_REPLY_SPOKEN);
    if (rc != GV3_LIVE_OK || !gv3_live_speech_busy(s)) h_fail("speak-before-bargein");
    if (!speak_pcm("bravo", pcm, GV3_LIVE_PCM_MAX, &n, expect)) h_fail("barge-pcm");
    rc = gv3_live_feed_pcm(s, pcm, n > 160 ? 160 : n, GV3_LIVE_RATE);
    if (rc != GV3_LIVE_OK) h_fail("barge-feed");
    if (gv3_live_speech_busy(s)) h_fail("bargein-still-busy");
    if (gv3_live_state(s) != GV3_LIVE_ST_LISTEN) h_fail("bargein-not-listen");
    if (gv3_live_speech_take(s, sp) != GV3_LIVE_INTERRUPT) h_fail("take-after-speech-interrupt");

    /* Finish a spoken turn after barge-in listen. */
    gv3_live_listen(s);
    feed_all(s, pcm, n);
    for (i = 0; i < 20; i++)
        gv3_live_feed_pcm(s, silence, 160, GV3_LIVE_RATE);
    if (gv3_live_last_mod(s) != GV3_LIVE_MOD_SPOKEN)
        gv3_live_end_utterance(s, GV3_LIVE_REPLY_WRITTEN);
    gv3_live_last_user(s, user, sizeof user);
    h_line("AFTER_BARGE_USER", user);

    rc = gv3_live_typed(s, "recall", GV3_LIVE_REPLY_WRITTEN);
    if (rc != GV3_LIVE_OK) h_fail("recall");
    gv3_live_last_reply(s, reply, sizeof reply);
    h_line("RECALL", reply);
    if (!reply[0] || gv_eq(reply, "none")) h_fail("recall-empty");

    if (gv3_live_persist(s) != GV3_LIVE_OK) h_fail("persist");
    h_kv("TURNS_BEFORE_RESTORE", gv3_live_turns(s));
    gv3_live_shutdown(s);
    gv_zero(s, sizeof *s);
    if (gv3_live_init(s, 0, persist) != GV3_LIVE_OK) h_fail("reinit");
    h_kv("TURNS_AFTER_RESTORE", gv3_live_turns(s));
    if (gv3_live_turns(s) < 2) h_fail("restore-turns");
    rc = gv3_live_typed(s, "recall", GV3_LIVE_REPLY_WRITTEN);
    if (rc != GV3_LIVE_OK) h_fail("recall-after-restore");
    gv3_live_last_reply(s, reply, sizeof reply);
    h_line("RECALL_RESTORED", reply);
    if (!reply[0] || gv_eq(reply, "none")) h_fail("restore-context-lost");

    /* Unknown speech fail-closed. */
    gv3_live_asr_clear();
    gv3_live_asr_teach_word("alpha");
    if (speak_pcm("zzzz unmatched", pcm, GV3_LIVE_PCM_MAX, &n, expect)) {
        u32 wn = 0;
        gv3_live_pcm_to_wav(pcm, n, expect, GV3_LIVE_WAV_CAP, &wn);
        rc = gv3_live_asr_recognize(expect, wn, rec, sizeof rec, &dist);
        h_kv("UNKNOWN_DIST", dist);
        h_kv("UNKNOWN_RC", (u32)(rc < 0 ? -rc : rc));
        if (rc == GV3_LIVE_OK && dist == 0)
            h_fail("unknown-accepted-as-exact");
    }

    gv3_live_turn_user(s, 0, user, sizeof user, &mod);
    h_line("RESTORED_TURN0", user);
    h_kv("RESTORED_TURN0_MOD", mod);

    h_kv("FAILS", g_fail);
    h_line("RESULT", g_fail ? "FAIL" : "PASS");
    write_evidence();
    gv3_live_shutdown(s);
    gv_free(expect);
    gv_free(pcm);
    gv_free(sp);
    gv_free(s);
    gv_flush();
    ExitProcess(g_fail ? 1 : 0);
}
