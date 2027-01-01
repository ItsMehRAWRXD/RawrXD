/* Bounded streaming recognition hooks for Genesis Live. Kernel32 only, no CRT.
   Templates are gv3_wav_measure feat[8] of taught WAVE audio. teach_word
   synthesizes the template with gv3_wav_speak from the word text. This is
   not open-vocabulary ASR and not ChatGPT Voice. */
#include "gv3_live.h"

static char g_word[GV3_LIVE_TEMPLATES][64];
static u32 g_feat[GV3_LIVE_TEMPLATES][8];
static u32 g_n;

static void live_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

int gv3_live_asr_clear(void)
{
    u32 i, k;
    for (i = 0; i < GV3_LIVE_TEMPLATES; i++) {
        g_word[i][0] = 0;
        for (k = 0; k < 8; k++)
            g_feat[i][k] = 0;
    }
    g_n = 0;
    return GV3_LIVE_OK;
}

u32 gv3_live_asr_templates(void)
{
    return g_n;
}

int gv3_live_asr_teach(const char *word, const u8 *wav, u32 n)
{
    u32 feat[8], i, wn;
    if (!word || !word[0] || !wav || !n)
        return GV3_LIVE_INVALID;
    wn = gv_len(word);
    if (wn < 1 || wn >= 64)
        return GV3_LIVE_CAPACITY;
    if (g_n >= GV3_LIVE_TEMPLATES)
        return GV3_LIVE_CAPACITY;
    if (!gv3_wav_measure(wav, n, feat))
        return GV3_LIVE_REJECT;
    for (i = 0; i < g_n; i++) {
        if (gv_eq(g_word[i], word)) {
            for (wn = 0; wn < 8; wn++)
                g_feat[i][wn] = feat[wn];
            return GV3_LIVE_OK;
        }
    }
    live_copy(g_word[g_n], 64, word);
    for (i = 0; i < 8; i++)
        g_feat[g_n][i] = feat[i];
    g_n++;
    return GV3_LIVE_OK;
}

int gv3_live_asr_teach_word(const char *word)
{
    u8 *wav;
    u32 n = 0;
    int rc;
    if (!word || !word[0])
        return GV3_LIVE_INVALID;
    wav = (u8 *)gv_alloc(GV3_LIVE_WAV_CAP);
    if (!wav)
        return GV3_LIVE_OOM;
    if (!gv3_wav_speak(word, wav, GV3_LIVE_WAV_CAP, &n)) {
        gv_free(wav);
        return GV3_LIVE_CAPACITY;
    }
    rc = gv3_live_asr_teach(word, wav, n);
    gv_free(wav);
    return rc;
}

int gv3_live_asr_recognize(const u8 *wav, u32 n, char *out, u32 cap, u32 *distance)
{
    u32 feat[8], i, k, best = 0xFFFFFFFFu, pick = 0, d;
    if (!wav || !n || !out || cap < 2)
        return GV3_LIVE_INVALID;
    out[0] = 0;
    if (!g_n)
        return GV3_LIVE_REJECT;
    if (!gv3_wav_measure(wav, n, feat))
        return GV3_LIVE_REJECT;
    for (i = 0; i < g_n; i++) {
        d = 0;
        for (k = 0; k < 8; k++)
            d += feat[k] > g_feat[i][k] ? feat[k] - g_feat[i][k] : g_feat[i][k] - feat[k];
        if (d < best) {
            best = d;
            pick = i;
        }
    }
    if (distance)
        *distance = best;
    if (best > GV3_LIVE_ASR_MAX_DIST)
        return GV3_LIVE_REJECT;
    live_copy(out, cap, g_word[pick]);
    return GV3_LIVE_OK;
}
