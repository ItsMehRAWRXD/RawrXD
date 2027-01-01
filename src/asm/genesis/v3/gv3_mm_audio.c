/* Bounded multimodal PCM waveform and onset/peak recovery.
   Kernel32 only, no CRT. Integer sample math only.
*/
#include "gv3_mm_audio.h"

static void aud_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 aud_abs16(i16 v)
{
    int x = (int)v;
    if (x < 0)
        x = -x;
    return (u32)x;
}

static int wave_ok(const Gv3MmWave *w)
{
    if (!w || !w->pcm || !w->n)
        return 0;
    if (w->n > GV3_MM_AUD_MAX_SAMPLES)
        return 0;
    if (w->rate != GV3_MM_AUD_RATE)
        return 0;
    if (w->channels != GV3_MM_AUD_CHANNELS)
        return 0;
    if (w->bits != GV3_MM_AUD_BITS)
        return 0;
    return 1;
}

static int aud_write_file(const char *path, const u8 *data, u32 n)
{
    HANDLE h;
    DWORD wrote;
    if (!path || !path[0] || !data || !n)
        return GV3_MM_AUD_INVALID;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_MM_AUD_INVALID;
    wrote = 0;
    if (!WriteFile(h, data, n, &wrote, 0) || wrote != n) {
        CloseHandle(h);
        return GV3_MM_AUD_INVALID;
    }
    CloseHandle(h);
    return GV3_MM_AUD_OK;
}

static void aud_put_le16(u8 *p, u32 v)
{
    p[0] = (u8)(v & 255u);
    p[1] = (u8)((v >> 8) & 255u);
}

static void aud_put_le32(u8 *p, u32 v)
{
    p[0] = (u8)(v & 255u);
    p[1] = (u8)((v >> 8) & 255u);
    p[2] = (u8)((v >> 16) & 255u);
    p[3] = (u8)((v >> 24) & 255u);
}

int gv3_mm_aud_clear(Gv3MmWave *w)
{
    if (!w)
        return GV3_MM_AUD_INVALID;
    aud_zero(w, sizeof *w);
    return GV3_MM_AUD_OK;
}

int gv3_mm_aud_create(Gv3MmWave *w, u32 n, u32 rate)
{
    u32 bytes;
    void *pcm;
    if (!w)
        return GV3_MM_AUD_INVALID;
    if (w->owned && w->pcm)
        gv3_mm_aud_destroy(w);
    aud_zero(w, sizeof *w);
    if (!n)
        return GV3_MM_AUD_INVALID;
    if (n > GV3_MM_AUD_MAX_SAMPLES)
        return GV3_MM_AUD_CAPACITY;
    if (rate != GV3_MM_AUD_RATE)
        return GV3_MM_AUD_UNSUPPORTED;
    bytes = n * 2u;
    pcm = VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pcm)
        return GV3_MM_AUD_OOM;
    w->rate = rate;
    w->channels = GV3_MM_AUD_CHANNELS;
    w->bits = GV3_MM_AUD_BITS;
    w->n = n;
    w->pcm = (i16 *)pcm;
    w->owned = 1;
    aud_zero(w->pcm, bytes);
    return GV3_MM_AUD_OK;
}

void gv3_mm_aud_destroy(Gv3MmWave *w)
{
    if (!w)
        return;
    if (w->owned && w->pcm)
        VirtualFree(w->pcm, 0, MEM_RELEASE);
    aud_zero(w, sizeof *w);
}

int gv3_mm_aud_set(Gv3MmWave *w, u32 i, i16 sample)
{
    if (!wave_ok(w) || i >= w->n)
        return GV3_MM_AUD_INVALID;
    w->pcm[i] = sample;
    return GV3_MM_AUD_OK;
}

int gv3_mm_aud_get(const Gv3MmWave *w, u32 i, i16 *sample)
{
    if (!wave_ok(w) || !sample || i >= w->n)
        return GV3_MM_AUD_INVALID;
    *sample = w->pcm[i];
    return GV3_MM_AUD_OK;
}

int gv3_mm_aud_synth_burst(Gv3MmWave *w, u32 n, u32 onset, u32 duration, i16 amp)
{
    u32 i, end;
    int rc;
    i16 s;
    if (!duration || onset >= n)
        return GV3_MM_AUD_INVALID;
    if (amp == 0)
        return GV3_MM_AUD_INVALID;
    rc = gv3_mm_aud_create(w, n, GV3_MM_AUD_RATE);
    if (rc != GV3_MM_AUD_OK)
        return rc;
    end = onset + duration;
    if (end > n || end < onset) {
        gv3_mm_aud_destroy(w);
        return GV3_MM_AUD_INVALID;
    }
    for (i = onset; i < end; i++) {
        s = ((i - onset) & 1u) ? (i16)(-amp) : amp;
        rc = gv3_mm_aud_set(w, i, s);
        if (rc != GV3_MM_AUD_OK) {
            gv3_mm_aud_destroy(w);
            return rc;
        }
    }
    return GV3_MM_AUD_OK;
}

int gv3_mm_aud_recover_event(const Gv3MmWave *w, u32 threshold, Gv3MmAudEvent *out)
{
    u32 i, a, peak_abs, peak_i;
    if (!out)
        return GV3_MM_AUD_INVALID;
    aud_zero(out, sizeof *out);
    if (!wave_ok(w) || !threshold)
        return GV3_MM_AUD_INVALID;
    out->threshold = threshold;
    peak_abs = 0;
    peak_i = 0;
    for (i = 0; i < w->n; i++) {
        a = aud_abs16(w->pcm[i]);
        if (!out->found_onset && a >= threshold) {
            out->found_onset = 1;
            out->onset = i;
        }
        if (a > peak_abs) {
            peak_abs = a;
            peak_i = i;
        }
    }
    if (peak_abs) {
        out->found_peak = 1;
        out->peak_index = peak_i;
        out->peak_abs = peak_abs;
    }
    if (!out->found_onset)
        return GV3_MM_AUD_REJECT;
    return GV3_MM_AUD_OK;
}

int gv3_mm_aud_save_raw_file(const Gv3MmWave *w, const char *path)
{
    u32 bytes;
    u8 *mem;
    u32 i;
    int rc;
    if (!wave_ok(w))
        return GV3_MM_AUD_INVALID;
    bytes = w->n * 2u;
    mem = (u8 *)VirtualAlloc(0, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem)
        return GV3_MM_AUD_OOM;
    for (i = 0; i < w->n; i++)
        aud_put_le16(mem + i * 2u, (u32)(unsigned short)w->pcm[i]);
    rc = aud_write_file(path, mem, bytes);
    VirtualFree(mem, 0, MEM_RELEASE);
    return rc;
}

int gv3_mm_aud_save_wav_file(const Gv3MmWave *w, const char *path)
{
    u32 data_bytes, total, i;
    u8 *mem;
    int rc;
    if (!wave_ok(w))
        return GV3_MM_AUD_INVALID;
    data_bytes = w->n * 2u;
    total = 44u + data_bytes;
    if (total > GV3_MM_AUD_MAX_FILE)
        return GV3_MM_AUD_CAPACITY;
    mem = (u8 *)VirtualAlloc(0, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem)
        return GV3_MM_AUD_OOM;
    aud_zero(mem, 44u);
    mem[0] = 'R';
    mem[1] = 'I';
    mem[2] = 'F';
    mem[3] = 'F';
    aud_put_le32(mem + 4, 36u + data_bytes);
    mem[8] = 'W';
    mem[9] = 'A';
    mem[10] = 'V';
    mem[11] = 'E';
    mem[12] = 'f';
    mem[13] = 'm';
    mem[14] = 't';
    mem[15] = ' ';
    aud_put_le32(mem + 16, 16u);
    aud_put_le16(mem + 20, 1u);
    aud_put_le16(mem + 22, w->channels);
    aud_put_le32(mem + 24, w->rate);
    aud_put_le32(mem + 28, w->rate * w->channels * (w->bits / 8u));
    aud_put_le16(mem + 32, (u32)(w->channels * (w->bits / 8u)));
    aud_put_le16(mem + 34, w->bits);
    mem[36] = 'd';
    mem[37] = 'a';
    mem[38] = 't';
    mem[39] = 'a';
    aud_put_le32(mem + 40, data_bytes);
    for (i = 0; i < w->n; i++)
        aud_put_le16(mem + 44u + i * 2u, (u32)(unsigned short)w->pcm[i]);
    rc = aud_write_file(path, mem, total);
    VirtualFree(mem, 0, MEM_RELEASE);
    return rc;
}
