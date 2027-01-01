// Win32 microphone/speaker host for Genesis Live. waveIn/waveOut only.
// Does not own conversation intelligence. Does not include Win32IDE.cpp.
#include "Win32IDE_LiveAudio.h"

#include <windows.h>
#include <mmsystem.h>
#include <cstring>

#pragma comment(lib, "winmm.lib")

namespace {

HWAVEOUT g_out = nullptr;
WAVEHDR g_hdr{};
std::vector<char> g_playBuf;
volatile LONG g_playing = 0;

std::string narrowDev(const wchar_t* w) {
    if (!w || !w[0]) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    std::string out(n > 0 ? n - 1 : 0, '\0');
    if (n > 1) WideCharToMultiByte(CP_UTF8, 0, w, -1, &out[0], n, nullptr, nullptr);
    return out;
}

void closeOut() {
    if (!g_out) return;
    waveOutReset(g_out);
    if (g_hdr.dwFlags & WHDR_PREPARED)
        waveOutUnprepareHeader(g_out, &g_hdr, sizeof(g_hdr));
    waveOutClose(g_out);
    g_out = nullptr;
    std::memset(&g_hdr, 0, sizeof(g_hdr));
    InterlockedExchange(&g_playing, 0);
}

bool parseWav(const uint8_t* wav, uint32_t n, const uint8_t** pcm, uint32_t* pcmN,
              uint32_t* rate, uint16_t* ch, uint16_t* bits) {
    if (!wav || n < 44 || !pcm || !pcmN || !rate || !ch || !bits) return false;
    if (std::memcmp(wav, "RIFF", 4) != 0 || std::memcmp(wav + 8, "WAVE", 4) != 0) return false;
    *ch = static_cast<uint16_t>(wav[22] | (wav[23] << 8));
    *rate = static_cast<uint32_t>(wav[24] | (wav[25] << 8) | (wav[26] << 16) | (wav[27] << 24));
    *bits = static_cast<uint16_t>(wav[34] | (wav[35] << 8));
    uint32_t dataN = static_cast<uint32_t>(wav[40] | (wav[41] << 8) | (wav[42] << 16) | (wav[43] << 24));
    if (44u + dataN > n) dataN = n - 44u;
    *pcm = wav + 44;
    *pcmN = dataN;
    return *ch && *rate && (*bits == 8 || *bits == 16) && *pcmN;
}

}  // namespace

bool LiveAudioProbe(LiveAudioDeviceInfo* info, std::string* error) {
    if (!info) {
        if (error) *error = "null device info";
        return false;
    }
    info->waveInCount = static_cast<int>(waveInGetNumDevs());
    info->waveOutCount = static_cast<int>(waveOutGetNumDevs());
    if (info->waveInCount > 0) {
        WAVEINCAPSW caps{};
        if (waveInGetDevCapsW(0, &caps, sizeof(caps)) == MMSYSERR_NOERROR)
            info->waveInName = narrowDev(caps.szPname);
    }
    if (info->waveOutCount > 0) {
        WAVEOUTCAPSW caps{};
        if (waveOutGetDevCapsW(0, &caps, sizeof(caps)) == MMSYSERR_NOERROR)
            info->waveOutName = narrowDev(caps.szPname);
    }
    if (info->waveInCount <= 0 && info->waveOutCount <= 0) {
        if (error) *error = "no waveIn or waveOut devices";
        return false;
    }
    return true;
}

bool LiveAudioCaptureMs(int milliseconds, int sampleRate, std::vector<int16_t>* pcm,
                        unsigned int* mm, std::string* error) {
    if (!pcm || milliseconds <= 0 || sampleRate <= 0) {
        if (error) *error = "invalid capture args";
        return false;
    }
    pcm->clear();
    if (waveInGetNumDevs() == 0) {
        if (mm) *mm = MMSYSERR_NODRIVER;
        if (error) *error = "no microphone devices";
        return false;
    }
    WAVEFORMATEX fmt{};
    fmt.wFormatTag = WAVE_FORMAT_PCM;
    fmt.nChannels = 1;
    fmt.nSamplesPerSec = static_cast<DWORD>(sampleRate);
    fmt.wBitsPerSample = 16;
    fmt.nBlockAlign = 2;
    fmt.nAvgBytesPerSec = fmt.nSamplesPerSec * 2;
    HWAVEIN in = nullptr;
    MMRESULT mr = waveInOpen(&in, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL);
    if (mm) *mm = mr;
    if (mr != MMSYSERR_NOERROR) {
        if (error) *error = "waveInOpen failed";
        return false;
    }
    const int samples = (sampleRate * milliseconds) / 1000;
    pcm->assign(static_cast<size_t>(samples), 0);
    WAVEHDR hdr{};
    hdr.lpData = reinterpret_cast<LPSTR>(pcm->data());
    hdr.dwBufferLength = static_cast<DWORD>(pcm->size() * sizeof(int16_t));
    mr = waveInPrepareHeader(in, &hdr, sizeof(hdr));
    if (mr != MMSYSERR_NOERROR) {
        if (mm) *mm = mr;
        waveInClose(in);
        if (error) *error = "waveInPrepareHeader failed";
        return false;
    }
    mr = waveInAddBuffer(in, &hdr, sizeof(hdr));
    if (mr != MMSYSERR_NOERROR) {
        if (mm) *mm = mr;
        waveInUnprepareHeader(in, &hdr, sizeof(hdr));
        waveInClose(in);
        if (error) *error = "waveInAddBuffer failed";
        return false;
    }
    mr = waveInStart(in);
    if (mr != MMSYSERR_NOERROR) {
        if (mm) *mm = mr;
        waveInReset(in);
        waveInUnprepareHeader(in, &hdr, sizeof(hdr));
        waveInClose(in);
        if (error) *error = "waveInStart failed";
        return false;
    }
    const DWORD start = GetTickCount();
    while (!(hdr.dwFlags & WHDR_DONE)) {
        if (GetTickCount() - start > static_cast<DWORD>(milliseconds + 2000))
            break;
        Sleep(10);
    }
    waveInStop(in);
    waveInReset(in);
    waveInUnprepareHeader(in, &hdr, sizeof(hdr));
    waveInClose(in);
    if (!(hdr.dwFlags & WHDR_DONE) || hdr.dwBytesRecorded < 2) {
        if (mm) *mm = MMSYSERR_ERROR;
        if (error) *error = "capture produced no samples";
        pcm->clear();
        return false;
    }
    pcm->resize(hdr.dwBytesRecorded / sizeof(int16_t));
    if (mm) *mm = MMSYSERR_NOERROR;
    return true;
}

bool LiveAudioPlayWav(const uint8_t* wav, uint32_t n, unsigned int* mm, std::string* error) {
    const uint8_t* pcm = nullptr;
    uint32_t pcmN = 0, rate = 0;
    uint16_t ch = 0, bits = 0;
    closeOut();
    if (waveOutGetNumDevs() == 0) {
        if (mm) *mm = MMSYSERR_NODRIVER;
        if (error) *error = "no speaker devices";
        return false;
    }
    if (!parseWav(wav, n, &pcm, &pcmN, &rate, &ch, &bits)) {
        if (error) *error = "invalid wav";
        return false;
    }
    WAVEFORMATEX fmt{};
    fmt.wFormatTag = WAVE_FORMAT_PCM;
    fmt.nChannels = ch;
    fmt.nSamplesPerSec = rate;
    fmt.wBitsPerSample = bits;
    fmt.nBlockAlign = static_cast<WORD>((bits / 8) * ch);
    fmt.nAvgBytesPerSec = rate * fmt.nBlockAlign;
    MMRESULT mr = waveOutOpen(&g_out, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL);
    if (mm) *mm = mr;
    if (mr != MMSYSERR_NOERROR) {
        g_out = nullptr;
        if (error) *error = "waveOutOpen failed";
        return false;
    }
    g_playBuf.assign(reinterpret_cast<const char*>(pcm), reinterpret_cast<const char*>(pcm) + pcmN);
    std::memset(&g_hdr, 0, sizeof(g_hdr));
    g_hdr.lpData = g_playBuf.data();
    g_hdr.dwBufferLength = static_cast<DWORD>(g_playBuf.size());
    mr = waveOutPrepareHeader(g_out, &g_hdr, sizeof(g_hdr));
    if (mr != MMSYSERR_NOERROR) {
        if (mm) *mm = mr;
        closeOut();
        if (error) *error = "waveOutPrepareHeader failed";
        return false;
    }
    mr = waveOutWrite(g_out, &g_hdr, sizeof(g_hdr));
    if (mm) *mm = mr;
    if (mr != MMSYSERR_NOERROR) {
        closeOut();
        if (error) *error = "waveOutWrite failed";
        return false;
    }
    InterlockedExchange(&g_playing, 1);
    const DWORD start = GetTickCount();
    const DWORD budget = 2000 + (rate ? (pcmN * 1000u) / (rate * fmt.nBlockAlign) : 1000);
    while (!(g_hdr.dwFlags & WHDR_DONE) && InterlockedCompareExchange(&g_playing, 1, 1) == 1) {
        if (GetTickCount() - start > budget)
            break;
        Sleep(10);
    }
    const bool done = (g_hdr.dwFlags & WHDR_DONE) != 0;
    closeOut();
    if (!done) {
        if (error) *error = "playback timeout";
        return false;
    }
    return true;
}

bool LiveAudioStopPlayback(std::string* error) {
    (void)error;
    closeOut();
    return true;
}

bool LiveAudioIsPlaying() {
    return InterlockedCompareExchange(&g_playing, 0, 0) != 0;
}

LiveAudioSmokeResult LiveAudioRunSmoke(const uint8_t* generatedWav, uint32_t generatedBytes) {
    LiveAudioSmokeResult r;
    LiveAudioDeviceInfo info;
    std::string err;
    r.probed = LiveAudioProbe(&info, &err) ? 1 : 0;
    if (!r.probed) {
        r.status = "NOT_RUN";
        r.detail = err.empty() ? "device probe failed" : err;
        return r;
    }
    r.detail = "in=" + std::to_string(info.waveInCount) + " out=" + std::to_string(info.waveOutCount);
    if (info.waveInCount > 0) {
        std::vector<int16_t> pcm;
        unsigned int mm = 0;
        r.captureMs = 200;
        if (LiveAudioCaptureMs(200, 8000, &pcm, &mm, &err)) {
            r.captured = 1;
            r.captureSamples = static_cast<int>(pcm.size());
        } else {
            r.captured = 0;
            r.lastMm = mm;
            r.detail += " capture_fail=" + err;
        }
    } else {
        r.detail += " capture=NOT_RUN_NO_MIC";
    }
    if (info.waveOutCount > 0 && generatedWav && generatedBytes >= 44) {
        unsigned int mm = 0;
        r.playBytes = static_cast<int>(generatedBytes);
        if (LiveAudioPlayWav(generatedWav, generatedBytes, &mm, &err)) {
            r.played = 1;
            r.stopped = LiveAudioStopPlayback(&err) ? 1 : 0;
        } else {
            r.played = 0;
            r.lastMm = mm;
            r.detail += " play_fail=" + err;
        }
    } else if (info.waveOutCount <= 0) {
        r.detail += " play=NOT_RUN_NO_SPEAKER";
    } else {
        r.detail += " play=NOT_RUN_NO_WAV";
    }
    if ((info.waveInCount > 0 && !r.captured) || (info.waveOutCount > 0 && generatedWav && !r.played))
        r.status = "FAIL";
    else if (!r.captured && !r.played)
        r.status = "NOT_RUN";
    else
        r.status = "PASS";
    return r;
}
