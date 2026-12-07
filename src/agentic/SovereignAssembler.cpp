// SovereignAssembler.cpp — Batch 213 increment 1: self-contained methods.
// Implements the CPU-only, self-contained interface: PE checksum verification,
// performance stats, active-kernel name. The MASM assembler/COFF/PE emitters
// (AssembleToBuffer/AssembleAndLink/AssembleToCOFF) are the larger remaining
// workstream and are declared in the header, implemented incrementally.
#include "agentic/SovereignAssembler.h"
#include <cstdio>
#include <cstring>

namespace SovereignAssembler {

// Active kernel state (scalar default).
static const char* g_active_name = "scalar";
static PerformanceStats g_stats{};

FindDelimiterFn g_findNextDelimiter = nullptr;

const char* GetActiveKernelName() { return g_active_name; }

void ResetPerformanceStats() { g_stats = PerformanceStats{}; }

PerformanceStats GetPerformanceStats() { return g_stats; }

void PrintKernelStatus() {
    std::printf("[SovereignAssembler] active=%s calls=%llu bytes=%llu hits=%llu misses=%llu\n",
        g_active_name,
        (unsigned long long)g_stats.callCount,
        (unsigned long long)g_stats.totalBytesScanned,
        (unsigned long long)g_stats.cacheHits,
        (unsigned long long)g_stats.cacheMisses);
}

// PE optional-header CheckSum verification (same algorithm as the Windows loader).
bool VerifyPEChecksum(const std::vector<uint8_t>& pe) {
    if (pe.size() < 0x40) return false;
    uint32_t peoff = 0;
    std::memcpy(&peoff, pe.data() + 0x3C, sizeof(peoff));
    if (peoff == 0 || peoff + 0x18 > pe.size()) return false;
    const size_t csumOff = static_cast<size_t>(peoff) + 0x18 + 0x40;  // optional header + CheckSum
    if (csumOff + 4 > pe.size()) return false;
    uint32_t expected = 0;
    std::memcpy(&expected, pe.data() + csumOff, sizeof(expected));
    // Compute: sum of 16-bit little-endian words, fold, + file length.
    uint64_t sum = 0;
    size_t i = 0;
    for (; i + 1 < pe.size(); i += 2)
        sum += static_cast<uint64_t>(pe[i]) | (static_cast<uint64_t>(pe[i + 1]) << 8);
    if (i < pe.size()) sum += pe[i];
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    sum = (sum & 0xFFFFu) + static_cast<uint64_t>(pe.size());
    return static_cast<uint32_t>(sum) == expected;
}

} // namespace SovereignAssembler