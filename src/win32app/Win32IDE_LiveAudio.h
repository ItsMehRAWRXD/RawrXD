#pragma once

// Win32 host for Genesis Live microphone capture and speaker playback.
// Windows audio APIs stay in this host. Intelligence remains Kernel32-only
// in src/asm/genesis/v3/gv3_live_*. Isolated from Win32IDE.cpp.

#include <cstdint>
#include <string>
#include <vector>

struct LiveAudioDeviceInfo {
    int waveInCount = 0;
    int waveOutCount = 0;
    std::string waveInName;
    std::string waveOutName;
};

struct LiveAudioSmokeResult {
    int probed = 0;
    int captured = 0;
    int played = 0;
    int stopped = 0;
    int captureMs = 0;
    int captureSamples = 0;
    int playBytes = 0;
    unsigned int lastMm = 0;
    std::string status;
    std::string detail;
};

bool LiveAudioProbe(LiveAudioDeviceInfo* info, std::string* error);
bool LiveAudioCaptureMs(int milliseconds, int sampleRate, std::vector<int16_t>* pcm, unsigned int* mm, std::string* error);
bool LiveAudioPlayWav(const uint8_t* wav, uint32_t n, unsigned int* mm, std::string* error);
bool LiveAudioStopPlayback(std::string* error);
bool LiveAudioIsPlaying();
LiveAudioSmokeResult LiveAudioRunSmoke(const uint8_t* generatedWav, uint32_t generatedBytes);
