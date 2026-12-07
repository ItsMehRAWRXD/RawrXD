// SovereignAssembler.cpp — Batch 213 increment 1: self-contained methods.
// Implements the CPU-only, self-contained interface: PE checksum verification,
// performance stats, active-kernel name. The MASM assembler/COFF/PE emitters
// (AssembleToBuffer/AssembleAndLink/AssembleToCOFF) are the larger remaining
// workstream and are declared in the header, implemented incrementally.
#include "agentic/SovereignAssembler.h"
#include <cstdio>
#include <cstring>
#include <map>\n#include <cstdlib>
#include <cctype>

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

// ---- AssembleToBuffer: real AMD64 codegen subset (Batch 213 core) ---------
// Supports: labels, mov reg,imm32, xor reg,reg, ret, jmp/call label.
// Emits .text with resolved rel32 fixups. No PE write.
bool AssembleToBuffer(const std::string& source, AssemblyResult& out, std::string& errorMsg) {
    out = AssemblyResult{};
    errorMsg.clear();
    struct Fixup { size_t pos; std::string label; bool call; };
    std::map<std::string, size_t> labels;
    std::vector<Fixup> fixups;
    std::vector<uint8_t> code;

    auto regId = [](const std::string& r) -> int {
        static const char* names[] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"};
        for (int i = 0; i < 8; ++i) if (r == names[i]) return i;
        if (r.size() == 3 && r[0]=='r' && isdigit((unsigned char)r[1])) {
            int n = atoi(r.c_str()+1); if (n>=8 && n<=15) return n;
        }
        return -1;
    };
    auto emit8 = [&](uint8_t b){ code.push_back(b); };
    auto emit32 = [&](int32_t v){ for(int i=0;i<4;++i) code.push_back((uint8_t)((uint32_t)v>>(8*i))); };

    size_t pos = 0;
    const size_t n = source.size();
    while (pos < n) {
        // Extract a line.
        size_t eol = source.find('\n', pos);
        if (eol == std::string::npos) eol = n;
        std::string line = source.substr(pos, eol - pos);
        pos = eol + 1;
        // Strip comments.
        size_t c = line.find(';'); if (c != std::string::npos) line = line.substr(0, c);
        c = line.find("//"); if (c != std::string::npos) line = line.substr(0, c);
        // Trim.
        size_t a = line.find_first_not_of(" \t\r");
        if (a == std::string::npos) continue;
        size_t b = line.find_last_not_of(" \t\r");
        line = line.substr(a, b - a + 1);
        if (line.empty()) continue;
        // Label?
        if (line.back() == ':') {
            labels[line.substr(0, line.size()-1)] = code.size();
            continue;
        }
        // Tokenize mnemonic + operands.
        size_t sp = line.find_first_of(" \t");
        std::string mnem = (sp == std::string::npos) ? line : line.substr(0, sp);
        std::string rest = (sp == std::string::npos) ? "" : line.substr(sp + 1);
        if (mnem == "ret") { emit8(0xC3); continue; }
        if (mnem == "jmp" || mnem == "call") {
            std::string lbl = rest;
            bool isCall = (mnem == "call");
            emit8(isCall ? 0xE8 : 0xE9);
            fixups.push_back(Fixup{code.size(), lbl, isCall});
            emit32(0);
            continue;
        }
        if (mnem == "mov") {
            size_t comma = rest.find(',');
            if (comma == std::string::npos) { errorMsg = "mov: missing ','"; return false; }
            std::string r = rest.substr(0, comma);
            std::string imm = rest.substr(comma + 1);
            int id = regId(r);
            if (id < 0) { errorMsg = "mov: bad reg " + r; return false; }
            long long v = atoll(imm.c_str());
            // REX.W C7 /0 id32 (mov r64, imm32 sign-extended)
            emit8(0x48); emit8(0xC7); emit8(0xC0 | (id & 7)); emit32((int32_t)v);
            if (id >= 8) { /* REX.B for r8-r15 */ code[code.size()-4] = 0x49; }
            continue;
        }
        if (mnem == "xor") {
            size_t comma = rest.find(',');
            if (comma == std::string::npos) { errorMsg = "xor: missing ','"; return false; }
            int a1 = regId(rest.substr(0, comma));
            int b1 = regId(rest.substr(comma + 1));
            if (a1 < 0 || b1 < 0) { errorMsg = "xor: bad reg"; return false; }
            emit8(0x48); emit8(0x31); emit8(0xC0 | ((a1 & 7) << 3) | (b1 & 7));
            continue;
        }
        errorMsg = "unknown mnemonic: " + mnem;
        return false;
    }
    // Resolve fixups.
    for (const Fixup& f : fixups) {
        auto it = labels.find(f.label);
        if (it == labels.end()) { errorMsg = "undefined label: " + f.label; return false; }
        int32_t rel = static_cast<int32_t>(it->second) - static_cast<int32_t>(f.pos + 4);
        for (int i = 0; i < 4; ++i) code[f.pos + i] = (uint8_t)((uint32_t)rel >> (8*i));
    }
    out.code = std::move(code);
    out.success = true;
    return true;
}

} // namespace SovereignAssembler