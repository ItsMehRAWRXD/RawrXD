/* Bounded energy VAD for Genesis Live. Kernel32 only, no CRT.
   Integer RMS/peak over 16-bit PCM. Not a speaker detector. */
#include "gv3_live.h"

static u32 live_abs16(i16 v)
{
    int x = (int)v;
    if (x < 0)
        x = -x;
    return (u32)x;
}

int gv3_live_vad_frame(const i16 *pcm, u32 n, u32 *rms, u32 *peak, int *voiced)
{
    u32 i, a, pk = 0;
    u64 sq = 0;
    u32 r;
    int v;
    if (!pcm || !n)
        return GV3_LIVE_INVALID;
    if (n > GV3_LIVE_PCM_MAX)
        return GV3_LIVE_CAPACITY;
    for (i = 0; i < n; i++) {
        a = live_abs16(pcm[i]);
        sq += (u64)a * (u64)a;
        if (a > pk)
            pk = a;
    }
    r = (u32)gv3_isqrt_u64(sq / n);
    v = (r >= GV3_LIVE_VAD_RMS || pk >= GV3_LIVE_VAD_PEAK) ? 1 : 0;
    if (rms)
        *rms = r;
    if (peak)
        *peak = pk;
    if (voiced)
        *voiced = v;
    return GV3_LIVE_OK;
}

int gv3_live_pcm_to_wav(const i16 *pcm, u32 n, u8 *wav, u32 cap, u32 *out_n)
{
    u32 i, data, riff, pos;
    if (!pcm || !n || !wav || !out_n)
        return GV3_LIVE_INVALID;
    if (n > GV3_LIVE_PCM_MAX)
        return GV3_LIVE_CAPACITY;
    data = n * 2u;
    if (44u + data > cap)
        return GV3_LIVE_CAPACITY;
    gv_zero(wav, 44);
    wav[0] = 'R'; wav[1] = 'I'; wav[2] = 'F'; wav[3] = 'F';
    wav[8] = 'W'; wav[9] = 'A'; wav[10] = 'V'; wav[11] = 'E';
    wav[12] = 'f'; wav[13] = 'm'; wav[14] = 't'; wav[15] = ' ';
    wav[16] = 16;
    wav[20] = 1;
    wav[22] = 1;
    wav[24] = 0x40; wav[25] = 0x1F;
    wav[28] = 0x80; wav[29] = 0x3E;
    wav[32] = 2;
    wav[34] = 16;
    wav[36] = 'd'; wav[37] = 'a'; wav[38] = 't'; wav[39] = 'a';
    riff = 36u + data;
    wav[4] = (u8)riff; wav[5] = (u8)(riff >> 8); wav[6] = (u8)(riff >> 16); wav[7] = (u8)(riff >> 24);
    wav[40] = (u8)data; wav[41] = (u8)(data >> 8); wav[42] = (u8)(data >> 16); wav[43] = (u8)(data >> 24);
    pos = 44;
    for (i = 0; i < n; i++) {
        u32 s = (u32)(unsigned short)pcm[i];
        wav[pos++] = (u8)s;
        wav[pos++] = (u8)(s >> 8);
    }
    *out_n = pos;
    return GV3_LIVE_OK;
}
