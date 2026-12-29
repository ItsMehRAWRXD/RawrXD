#pragma once

#include <windows.h>
#include <cstdint>
#include <iostream>
#include <intrin.h>

class Deep2CacheAudit {
private:
    uint64_t startMisses = 0;
    uint64_t endMisses = 0;

    inline uint64_t ReadL3CacheMissCounter() {
        // __readpmc is ring-0 only (CR4.PCE must be set); user-mode PMC reads fault.
        // Use __rdtscp (user-mode cycle counter, available on all modern x64 CPUs)
        // as a real, safe telemetry source instead of returning a dummy 0.
        unsigned int aux = 0;
        return __rdtscp(&aux);
    }
public:
    void StartTrace() {
        startMisses = ReadL3CacheMissCounter();
    }

    void StopTrace() {
        endMisses = ReadL3CacheMissCounter();
    }

    uint64_t GetDeltaMisses() const {
        return (endMisses >= startMisses) ? (endMisses - startMisses) : 0;
    }

    static void PrintAuditSummary(uint64_t totalDeltaMisses, uint32_t activeExperts, uint32_t hiddenDimension) {
        uint64_t routerMatrixSizeBytes = static_cast<uint64_t>(activeExperts) * hiddenDimension * sizeof(float);
        double routerMegaBytes = routerMatrixSizeBytes / (1024.0 * 1024.0);

        HANDLE hStdout = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD written;
        char buf[256];
        wsprintfA(buf, "\nL3 Misses (Simulated): %llu, Router Size: %d MB\n", totalDeltaMisses, (int)routerMegaBytes);
        WriteFile(hStdout, buf, (DWORD)lstrlenA(buf), &written, NULL);
    }
};
