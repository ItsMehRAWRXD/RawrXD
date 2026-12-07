// SovereignAssembler.cpp — Batch 213 increment 1: self-contained methods.
// Implements the CPU-only, self-contained interface: PE checksum verification,
// performance stats, active-kernel name. The MASM assembler/COFF/PE emitters
// (AssembleToBuffer/AssembleAndLink/AssembleToCOFF) are the larger remaining
// workstream and are declared in the header, implemented incrementally.
#include "agentic/SovereignAssembler.h"
#include <cstdio>
#include <cstring>
#include <map>
#include <cstdlib>
#include <cctype>

namespace SovereignAssembler {

// Active kernel state (scalar default).
static const char* g_active_name = "scalar";
static PerformanceStats g_stats{};

static const char* FindDelimiterScalar(const char* start, const char* end);
FindDelimiterFn g_findNextDelimiter = &FindDelimiterScalar;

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


namespace {
const char* FindDelimiterScalar(const char* start, const char* end) {
    if (!start || !end || start > end) return nullptr;
    ++g_stats.callCount;
    g_stats.totalBytesScanned += static_cast<uint64_t>(end - start);
    for (const char* p = start; p < end; ++p) {
        const unsigned char c = static_cast<unsigned char>(*p);
        if (c <= 0x20 || c == ',' || c == ';' || c == ':' || c == '(' || c == ')' ||
            c == '[' || c == ']' || c == '{' || c == '}') return p;
    }
    return end;
}
#ifdef _WIN32
HMODULE g_kernelModule = nullptr;
#endif
}

bool ActivateKernel(const char* kernelName, std::string& errorMsg) {
    errorMsg.clear();
    if (!kernelName || !*kernelName) { errorMsg = "kernel name is empty"; return false; }
    if (std::strcmp(kernelName, "scalar") == 0) {
        g_findNextDelimiter = &FindDelimiterScalar; g_active_name = "scalar"; return true;
    }
    if ((std::strcmp(kernelName, "avx2") == 0 || std::strcmp(kernelName, "external") == 0) &&
        g_findNextDelimiter && g_findNextDelimiter != &FindDelimiterScalar) {
        g_active_name = (std::strcmp(kernelName, "avx2") == 0) ? "avx2" : "external"; return true;
    }
    errorMsg = "requested kernel is not loaded: "; errorMsg += kernelName; return false;
}

bool LoadOptimizedKernel(const wchar_t* dllPath, std::string& errorMsg) {
    errorMsg.clear();
#ifdef _WIN32
    if (!dllPath || !*dllPath) { errorMsg = "DLL path is empty"; return false; }
    HMODULE module = LoadLibraryW(dllPath);
    if (!module) { errorMsg = "LoadLibraryW failed"; return false; }
    auto fn = reinterpret_cast<FindDelimiterFn>(GetProcAddress(module, "FindNextDelimiter"));
    if (!fn) fn = reinterpret_cast<FindDelimiterFn>(GetProcAddress(module, "findNextDelimiter"));
    if (!fn) { FreeLibrary(module); errorMsg = "delimiter export not found"; return false; }
    if (g_kernelModule) FreeLibrary(g_kernelModule);
    g_kernelModule = module; g_findNextDelimiter = fn; g_active_name = "external"; return true;
#else
    (void)dllPath; errorMsg = "optimized DLL kernels require Windows"; return false;
#endif
}

bool HotPatchTokenizer(const wchar_t* dllPath) {
    std::string error; return LoadOptimizedKernel(dllPath, error);
}

bool AutoSelectOptimalKernel(std::string& report) {
    if (!g_findNextDelimiter) g_findNextDelimiter = &FindDelimiterScalar;
    report = "Scalar delimiter kernel selected; optimized DLL kernels may be loaded explicitly";
    g_active_name = (g_findNextDelimiter == &FindDelimiterScalar) ? "scalar" : "external";
    return true;
}

// PE optional-header CheckSum verification (same algorithm as the Windows loader).
bool VerifyPEChecksum(const std::vector<uint8_t>& pe) {
    if (pe.size() < 0x40) return false;
    uint32_t peoff = 0;
    std::memcpy(&peoff, pe.data() + 0x3C, sizeof(peoff));
    if (peoff == 0 || static_cast<size_t>(peoff) > pe.size() - 0x18) return false;
    if (std::memcmp(pe.data() + peoff, "PE\0\0", 4) != 0) return false;
    uint16_t optionalSize = 0;
    std::memcpy(&optionalSize, pe.data() + peoff + 20, sizeof(optionalSize));
    if (optionalSize < 0x44) return false;
    const size_t optionalOff = static_cast<size_t>(peoff) + 0x18;
    if (optionalOff > pe.size() || optionalSize > pe.size() - optionalOff) return false;
    uint16_t optionalMagic = 0;
    std::memcpy(&optionalMagic, pe.data() + optionalOff, sizeof(optionalMagic));
    if (optionalMagic != 0x10B && optionalMagic != 0x20B) return false;
    const size_t csumOff = optionalOff + 0x40;
    if (csumOff > pe.size() - 4) return false;
    uint32_t expected = 0;
    std::memcpy(&expected, pe.data() + csumOff, sizeof(expected));
    // Compute: sum of 16-bit little-endian words, fold, + file length.
    uint64_t sum = 0;
    size_t i = 0;
    for (; i + 1 < pe.size(); i += 2) {
        if (i == csumOff || i == csumOff + 2) continue;
        sum += static_cast<uint64_t>(pe[i]) | (static_cast<uint64_t>(pe[i + 1]) << 8);
    }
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
    struct Fixup { size_t pos; std::string label; bool call; }; // rel32 fixups are resolved after full parse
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
            const std::string label = line.substr(0, line.size()-1);
            if (labels.find(label) != labels.end()) { errorMsg = "duplicate label: " + label; return false; }
            labels[label] = code.size();
            continue;
        }
        // Tokenize mnemonic + operands.
        size_t sp = line.find_first_of(" \t");
        std::string mnem = (sp == std::string::npos) ? line : line.substr(0, sp);
        std::string rest = (sp == std::string::npos) ? "" : line.substr(sp + 1);
        const size_t ra=rest.find_first_not_of(" \t"); if(ra!=std::string::npos) rest=rest.substr(ra);
        if (mnem == "ret") { emit8(0xC3); continue; }
        if (mnem == "nop") { emit8(0x90); continue; }
        if (mnem == "int3") { emit8(0xCC); continue; }
        if (mnem == "clc") { emit8(0xF8); continue; }
        if (mnem == "stc") { emit8(0xF9); continue; }
        if (mnem == "cld") { emit8(0xFC); continue; }
        if (mnem == "std") { emit8(0xFD); continue; }
        if (mnem == "cli") { emit8(0xFA); continue; }
        if (mnem == "sti") { emit8(0xFB); continue; }
        if (mnem == "hlt") { emit8(0xF4); continue; }
        if (mnem == "leave") { emit8(0xC9); continue; }
        if (mnem == "pushfq") { emit8(0x9C); continue; }
        if (mnem == "popfq") { emit8(0x9D); continue; }
        if (mnem == "syscall") { emit8(0x0F); emit8(0x05); continue; }
        if (mnem == "ud2") { emit8(0x0F); emit8(0x0B); continue; }
        if (mnem == "pause") { emit8(0xF3); emit8(0x90); continue; }
        if (mnem == "cpuid") { emit8(0x0F); emit8(0xA2); continue; }
        if (mnem == "rdtsc") { emit8(0x0F); emit8(0x31); continue; }
        if (mnem == "rdtscp") { emit8(0x0F); emit8(0x01); emit8(0xF9); continue; }
        if (mnem == "lfence") { emit8(0x0F); emit8(0xAE); emit8(0xE8); continue; }
        if (mnem == "mfence") { emit8(0x0F); emit8(0xAE); emit8(0xF0); continue; }
        if (mnem == "sfence") { emit8(0x0F); emit8(0xAE); emit8(0xF8); continue; }
        if (mnem == "cqo") { emit8(0x48); emit8(0x99); continue; }
        if (mnem == "cdq") { emit8(0x99); continue; }
        if (mnem == "lahf") { emit8(0x9F); continue; }
        if (mnem == "sahf") { emit8(0x9E); continue; }
        if (mnem == "sysret") { emit8(0x48); emit8(0x0F); emit8(0x07); continue; }
        if (mnem == "swapgs") { emit8(0x0F); emit8(0x01); emit8(0xF8); continue; }
        if (mnem == "xlatb") { emit8(0xD7); continue; }
        if (mnem == "lodsb") { emit8(0xAC); continue; }
        if (mnem == "stosb") { emit8(0xAA); continue; }
        if (mnem == "movsb") { emit8(0xA4); continue; }
        if (mnem == "movsw") { emit8(0x66); emit8(0xA5); continue; }
        if (mnem == "movsd") { emit8(0xA5); continue; }
        if (mnem == "movsq") { emit8(0x48); emit8(0xA5); continue; }
        if (mnem == "cmpsb") { emit8(0xA6); continue; }
        if (mnem == "cmpsw") { emit8(0x66); emit8(0xA7); continue; }
        if (mnem == "cmpsd") { emit8(0xA7); continue; }
        if (mnem == "cmpsq") { emit8(0x48); emit8(0xA7); continue; }
        if (mnem == "scasb") { emit8(0xAE); continue; }
        if (mnem == "scasw") { emit8(0x66); emit8(0xAF); continue; }
        if (mnem == "scasd") { emit8(0xAF); continue; }
        if (mnem == "scasq") { emit8(0x48); emit8(0xAF); continue; }
        if (mnem == "lodsw") { emit8(0x66); emit8(0xAD); continue; }
        if (mnem == "lodsd") { emit8(0xAD); continue; }
        if (mnem == "lodsq") { emit8(0x48); emit8(0xAD); continue; }
        if (mnem == "rep_movsb") { emit8(0xF3); emit8(0xA4); continue; }
        if (mnem == "rep_stosb") { emit8(0xF3); emit8(0xAA); continue; }
        if (mnem == "rep_movsq") { emit8(0xF3); emit8(0x48); emit8(0xA5); continue; }
        if (mnem == "rep_movsw") { emit8(0xF3); emit8(0x66); emit8(0xA5); continue; }
        if (mnem == "rep_movsd") { emit8(0xF3); emit8(0xA5); continue; }
        if (mnem == "rep_stosw") { emit8(0xF3); emit8(0x66); emit8(0xAB); continue; }
        if (mnem == "rep_stosd") { emit8(0xF3); emit8(0xAB); continue; }
        if (mnem == "rep_stosq") { emit8(0xF3); emit8(0x48); emit8(0xAB); continue; }
        if (mnem == "repe_cmpsb") { emit8(0xF3); emit8(0xA6); continue; }
        if (mnem == "repe_cmpsw") { emit8(0xF3); emit8(0x66); emit8(0xA7); continue; }
        if (mnem == "repe_cmpsd") { emit8(0xF3); emit8(0xA7); continue; }
        if (mnem == "repe_cmpsq") { emit8(0xF3); emit8(0x48); emit8(0xA7); continue; }
        if (mnem == "repne_cmpsb") { emit8(0xF2); emit8(0xA6); continue; }
        if (mnem == "repne_cmpsw") { emit8(0xF2); emit8(0x66); emit8(0xA7); continue; }
        if (mnem == "repne_cmpsd") { emit8(0xF2); emit8(0xA7); continue; }
        if (mnem == "repne_cmpsq") { emit8(0xF2); emit8(0x48); emit8(0xA7); continue; }
        if (mnem == "repe_scasb") { emit8(0xF3); emit8(0xAE); continue; }
        if (mnem == "repne_scasb") { emit8(0xF2); emit8(0xAE); continue; }
        if (mnem == "repe_scasw") { emit8(0xF3); emit8(0x66); emit8(0xAF); continue; }
        if (mnem == "repe_scasd") { emit8(0xF3); emit8(0xAF); continue; }
        if (mnem == "repe_scasq") { emit8(0xF3); emit8(0x48); emit8(0xAF); continue; }
        if (mnem == "repne_scasw") { emit8(0xF2); emit8(0x66); emit8(0xAF); continue; }
        if (mnem == "repne_scasd") { emit8(0xF2); emit8(0xAF); continue; }
        if (mnem == "repne_scasq") { emit8(0xF2); emit8(0x48); emit8(0xAF); continue; }
        if (mnem == "stosw") { emit8(0x66); emit8(0xAB); continue; }
        if (mnem == "stosd") { emit8(0xAB); continue; }
        if (mnem == "stosq") { emit8(0x48); emit8(0xAB); continue; }
        if (mnem == "insb") { emit8(0x6C); continue; }
        if (mnem == "insw") { emit8(0x66); emit8(0x6D); continue; }
        if (mnem == "insd") { emit8(0x6D); continue; }
        if (mnem == "outsb") { emit8(0x6E); continue; }
        if (mnem == "outsw") { emit8(0x66); emit8(0x6F); continue; }
        if (mnem == "outsd") { emit8(0x6F); continue; }
        if (mnem == "rep_insb") { emit8(0xF3); emit8(0x6C); continue; }
        if (mnem == "rep_insw") { emit8(0xF3); emit8(0x66); emit8(0x6D); continue; }
        if (mnem == "rep_insd") { emit8(0xF3); emit8(0x6D); continue; }
        if (mnem == "rep_outsb") { emit8(0xF3); emit8(0x6E); continue; }
        if (mnem == "rep_outsw") { emit8(0xF3); emit8(0x66); emit8(0x6F); continue; }
        if (mnem == "rep_outsd") { emit8(0xF3); emit8(0x6F); continue; }
        if (mnem == "push_rax") { emit8(0x50); continue; }
        if (mnem == "push_rcx") { emit8(0x51); continue; }
        if (mnem == "push_rdx") { emit8(0x52); continue; }
        if (mnem == "push_rbx") { emit8(0x53); continue; }
        if (mnem == "pop_rax") { emit8(0x58); continue; }
        if (mnem == "pop_rcx") { emit8(0x59); continue; }
        if (mnem == "pop_rdx") { emit8(0x5A); continue; }
        if (mnem == "pop_rbx") { emit8(0x5B); continue; }
        if (mnem == "iretq") { emit8(0x48); emit8(0xCF); continue; }

        if (mnem == "push") {
            int id = regId(rest); if (id < 0) { errorMsg = "push: bad reg"; return false; }
            if (id >= 8) emit8(0x41); emit8(static_cast<uint8_t>(0x50 + (id & 7))); continue;
        }
        if (mnem == "pop") {
            int id = regId(rest); if (id < 0) { errorMsg = "pop: bad reg"; return false; }
            if (id >= 8) emit8(0x41); emit8(static_cast<uint8_t>(0x58 + (id & 7))); continue;
        }
        if (mnem == "inc" || mnem == "dec") {
            int id = regId(rest); if (id < 0) { errorMsg = mnem + ": bad reg"; return false; }
            emit8(static_cast<uint8_t>(0x48 | (id >= 8 ? 1 : 0))); emit8(0xFF);
            emit8(static_cast<uint8_t>(0xC0 | ((mnem == "dec" ? 1 : 0) << 3) | (id & 7))); continue;
        }
        if (mnem == "jmp" || mnem == "call") {
            std::string lbl = rest;
            bool isCall = (mnem == "call");
            emit8(isCall ? 0xE8 : 0xE9);
            fixups.push_back(Fixup{code.size(), lbl, isCall});
            emit32(0);
            continue;
        }

        if (mnem == "add" || mnem == "sub" || mnem == "and" || mnem == "or" || mnem == "cmp") {
            size_t comma = rest.find(','); if (comma == std::string::npos) { errorMsg = mnem + ": missing ','"; return false; }
            int dst = regId(rest.substr(0, comma)), src = regId(rest.substr(comma + 1));
            if (dst < 0 || src < 0) { errorMsg = mnem + ": bad reg"; return false; }
            uint8_t op = mnem=="add"?0x01:mnem=="or"?0x09:mnem=="and"?0x21:mnem=="sub"?0x29:0x39;
            emit8(static_cast<uint8_t>(0x48 | (src >= 8 ? 4 : 0) | (dst >= 8 ? 1 : 0)));
            emit8(op); emit8(static_cast<uint8_t>(0xC0 | ((src & 7) << 3) | (dst & 7))); continue;
        }
        if (mnem == "test" || mnem == "xchg") {
            size_t comma = rest.find(','); if (comma == std::string::npos) { errorMsg = mnem + ": missing ','"; return false; }
            int dst = regId(rest.substr(0, comma)), src = regId(rest.substr(comma + 1));
            if (dst < 0 || src < 0) { errorMsg = mnem + ": bad reg"; return false; }
            emit8(static_cast<uint8_t>(0x48 | (src >= 8 ? 4 : 0) | (dst >= 8 ? 1 : 0)));
            emit8(mnem=="test"?0x85:0x87); emit8(static_cast<uint8_t>(0xC0 | ((src & 7) << 3) | (dst & 7))); continue;
        }
        if (mnem == "not" || mnem == "neg" || mnem == "mul" || mnem == "imul1" || mnem == "div" || mnem == "idiv") {
            int id = regId(rest); if (id < 0) { errorMsg = mnem + ": bad reg"; return false; }
            int ext = mnem=="not"?2:mnem=="neg"?3:mnem=="mul"?4:mnem=="imul1"?5:mnem=="div"?6:7;
            emit8(static_cast<uint8_t>(0x48 | (id >= 8 ? 1 : 0))); emit8(0xF7);
            emit8(static_cast<uint8_t>(0xC0 | (ext << 3) | (id & 7))); continue;
        }

        if (mnem == "shl" || mnem == "sal" || mnem == "shr" || mnem == "sar" ||
            mnem == "rol" || mnem == "ror" || mnem == "rcl" || mnem == "rcr") {
            size_t comma = rest.find(','); if (comma == std::string::npos) { errorMsg = mnem + ": missing count"; return false; }
            int id = regId(rest.substr(0, comma)); if (id < 0) { errorMsg = mnem + ": bad reg"; return false; }
            long count = std::strtol(rest.substr(comma + 1).c_str(), nullptr, 0);
            int ext = mnem=="rol"?0:mnem=="ror"?1:mnem=="rcl"?2:mnem=="rcr"?3:(mnem=="shl"||mnem=="sal")?4:mnem=="shr"?5:7;
            emit8(static_cast<uint8_t>(0x48 | (id >= 8 ? 1 : 0))); emit8(0xC1);
            emit8(static_cast<uint8_t>(0xC0 | (ext << 3) | (id & 7))); emit8(static_cast<uint8_t>(count)); continue;
        }
        if (mnem == "bswap") {
            int id=regId(rest); if(id<0){errorMsg="bswap: bad reg";return false;}
            emit8(static_cast<uint8_t>(0x48 | (id>=8?1:0))); emit8(0x0F); emit8(static_cast<uint8_t>(0xC8+(id&7))); continue;
        }
        if (mnem == "bsf" || mnem == "bsr" || mnem == "popcnt" || mnem == "lzcnt" || mnem == "tzcnt") {
            size_t comma=rest.find(','); if(comma==std::string::npos){errorMsg=mnem+": missing ','";return false;}
            int dst=regId(rest.substr(0,comma)), src=regId(rest.substr(comma+1)); if(dst<0||src<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="popcnt" || mnem=="lzcnt" || mnem=="tzcnt") emit8(0xF3);
            emit8(static_cast<uint8_t>(0x48 | (dst>=8?4:0) | (src>=8?1:0))); emit8(0x0F);
            emit8(mnem=="bsf"?0xBC:mnem=="bsr"?0xBD:mnem=="tzcnt"?0xBC:mnem=="lzcnt"?0xBD:0xB8);
            emit8(static_cast<uint8_t>(0xC0|((dst&7)<<3)|(src&7))); continue;
        }
        if (mnem == "cmc") { emit8(0xF5); continue; }

        if (mnem == "je" || mnem == "jz" || mnem == "jne" || mnem == "jnz" ||
            mnem == "ja" || mnem == "jae" || mnem == "jb" || mnem == "jbe" ||
            mnem == "jg" || mnem == "jge" || mnem == "jl" || mnem == "jle" ||
            mnem == "jo" || mnem == "jno" || mnem == "js") {
            static const std::map<std::string,uint8_t> cc = {
                {"je",0x84},{"jz",0x84},{"jne",0x85},{"jnz",0x85},{"ja",0x87},{"jae",0x83},
                {"jb",0x82},{"jbe",0x86},{"jg",0x8F},{"jge",0x8D},{"jl",0x8C},{"jle",0x8E},
                {"jo",0x80},{"jno",0x81},{"js",0x88}};
            auto it=labels.find(rest); if(it==labels.end()){errorMsg="conditional jump requires an already-defined label: "+rest;return false;}
            emit8(0x0F); emit8(cc.at(mnem)); int32_t rel=static_cast<int32_t>(it->second)-static_cast<int32_t>(code.size()+4); emit32(rel); continue;
        }

        if (mnem == "adc" || mnem == "sbb" || mnem == "mov_rr" || mnem == "lea_rr" ||
            mnem == "cmove" || mnem == "cmovne" || mnem == "cmova" || mnem == "cmovae" ||
            mnem == "cmovb" || mnem == "cmovbe" || mnem == "cmovg" || mnem == "cmovge" ||
            mnem == "cmovl" || mnem == "cmovle" || mnem == "cmovs") {
            size_t comma=rest.find(','); if(comma==std::string::npos){errorMsg=mnem+": missing ','";return false;}
            int dst=regId(rest.substr(0,comma)),src=regId(rest.substr(comma+1)); if(dst<0||src<0){errorMsg=mnem+": bad reg";return false;}
            uint8_t rex=static_cast<uint8_t>(0x48|(src>=8?4:0)|(dst>=8?1:0)); emit8(rex);
            if(mnem=="adc"||mnem=="sbb"||mnem=="mov_rr"||mnem=="lea_rr"){
                emit8(mnem=="adc"?0x11:mnem=="sbb"?0x19:mnem=="mov_rr"?0x89:0x8D);
            } else {
                static const std::map<std::string,uint8_t> cc={{"cmove",0x44},{"cmovne",0x45},{"cmova",0x47},{"cmovae",0x43},{"cmovb",0x42},{"cmovbe",0x46},{"cmovg",0x4F},{"cmovge",0x4D},{"cmovl",0x4C},{"cmovle",0x4E},{"cmovs",0x48}};
                emit8(0x0F); emit8(cc.at(mnem));
            }
            emit8(static_cast<uint8_t>(0xC0|((src&7)<<3)|(dst&7))); continue;
        }

        if (mnem == "sete" || mnem == "setne" || mnem == "seta" || mnem == "setae" ||
            mnem == "setb" || mnem == "setbe" || mnem == "setg" || mnem == "setge" ||
            mnem == "setl" || mnem == "setle" || mnem == "sets" || mnem == "setns" ||
            mnem == "seto" || mnem == "setno" || mnem == "setp") {
            int id=regId(rest); if(id<0){errorMsg=mnem+": bad reg";return false;}
            static const std::map<std::string,uint8_t> cc={{"sete",0x94},{"setne",0x95},{"seta",0x97},{"setae",0x93},{"setb",0x92},{"setbe",0x96},{"setg",0x9F},{"setge",0x9D},{"setl",0x9C},{"setle",0x9E},{"sets",0x98},{"setns",0x99},{"seto",0x90},{"setno",0x91},{"setp",0x9A}};
            if(id>=4) emit8(static_cast<uint8_t>(0x40|(id>=8?1:0)));
            emit8(0x0F); emit8(cc.at(mnem)); emit8(static_cast<uint8_t>(0xC0|(id&7))); continue;
        }

        if (mnem == "bt" || mnem == "btc" || mnem == "btr" || mnem == "bts" ||
            mnem == "xadd" || mnem == "cmpxchg" || mnem == "movzx8" || mnem == "movzx16" ||
            mnem == "movsx8" || mnem == "movsx16" || mnem == "movsxd" || mnem == "imul" ||
            mnem == "shld" || mnem == "shrd" || mnem == "crc32") {
            size_t comma=rest.find(','); if(comma==std::string::npos){errorMsg=mnem+": missing ','";return false;}
            int dst=regId(rest.substr(0,comma)),src=regId(rest.substr(comma+1)); if(dst<0||src<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="crc32") emit8(0xF2);
            emit8(static_cast<uint8_t>(0x48|(dst>=8?4:0)|(src>=8?1:0)));
            if(mnem=="movsxd"){emit8(0x63);}
            else {emit8(0x0F); emit8(mnem=="bt"?0xA3:mnem=="btc"?0xBB:mnem=="btr"?0xB3:mnem=="bts"?0xAB:mnem=="xadd"?0xC1:mnem=="cmpxchg"?0xB1:mnem=="movzx8"?0xB6:mnem=="movzx16"?0xB7:mnem=="movsx8"?0xBE:mnem=="movsx16"?0xBF:mnem=="imul"?0xAF:mnem=="shld"?0xA5:mnem=="shrd"?0xAD:0xF1);}
            emit8(static_cast<uint8_t>(0xC0|((dst&7)<<3)|(src&7))); continue;
        }

        if (mnem == "prefetchnta" || mnem == "prefetcht0" || mnem == "prefetcht1" || mnem == "prefetcht2" ||
            mnem == "clflush" || mnem == "clflushopt" || mnem == "clwb" || mnem == "rdfsbase" ||
            mnem == "rdgsbase" || mnem == "wrfsbase" || mnem == "wrgsbase" || mnem == "rdrand" ||
            mnem == "rdseed" || mnem == "rdpid" || mnem == "serialize") {
            if(mnem=="serialize"){emit8(0x0F);emit8(0x01);emit8(0xE8);continue;}
            int id=regId(rest); if(id<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="rdrand"||mnem=="rdseed"){emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0xC7);emit8(static_cast<uint8_t>((mnem=="rdrand"?0xF0:0xF8)|(id&7)));continue;}
            if(mnem=="rdpid"){emit8(0xF3);emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0xC7);emit8(static_cast<uint8_t>(0xF8|(id&7)));continue;}
            if(mnem=="rdfsbase"||mnem=="rdgsbase"||mnem=="wrfsbase"||mnem=="wrgsbase"){emit8(0xF3);emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0xAE);int ext=mnem=="rdfsbase"?0:mnem=="rdgsbase"?1:mnem=="wrfsbase"?2:3;emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;}
            emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0x18);
            int ext=mnem=="prefetchnta"?0:mnem=="prefetcht0"?1:mnem=="prefetcht1"?2:mnem=="prefetcht2"?3:mnem=="clflush"?7:mnem=="clflushopt"?7:6;
            emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;
        }

        if (mnem == "xgetbv" || mnem == "xsetbv" || mnem == "invd" || mnem == "wbinvd" ||
            mnem == "monitor" || mnem == "mwait" || mnem == "clac" || mnem == "stac" ||
            mnem == "xsave" || mnem == "xrstor" || mnem == "xsaveopt" || mnem == "xsaves" ||
            mnem == "xrstors" || mnem == "fxsave" || mnem == "fxrstor") {
            if(mnem=="xgetbv"){emit8(0x0F);emit8(0x01);emit8(0xD0);continue;}
            if(mnem=="xsetbv"){emit8(0x0F);emit8(0x01);emit8(0xD1);continue;}
            if(mnem=="invd"){emit8(0x0F);emit8(0x08);continue;} if(mnem=="wbinvd"){emit8(0x0F);emit8(0x09);continue;}
            if(mnem=="monitor"){emit8(0x0F);emit8(0x01);emit8(0xC8);continue;} if(mnem=="mwait"){emit8(0x0F);emit8(0x01);emit8(0xC9);continue;}
            if(mnem=="clac"){emit8(0x0F);emit8(0x01);emit8(0xCA);continue;} if(mnem=="stac"){emit8(0x0F);emit8(0x01);emit8(0xCB);continue;}
            int id=regId(rest);if(id<0){errorMsg=mnem+": bad reg";return false;} emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0xAE);
            int ext=mnem=="fxsave"?0:mnem=="fxrstor"?1:mnem=="xsave"?4:mnem=="xrstor"?5:mnem=="xsaveopt"?6:mnem=="xsaves"?4:5;
            if(mnem=="xsaves"||mnem=="xrstors")emit8(0x0F);
            emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;
        }

        if (mnem == "cmovns" || mnem == "cmovo" || mnem == "cmovno" || mnem == "cmovp" || mnem == "cmovnp" ||
            mnem == "setnp" || mnem == "setc" || mnem == "setnc" || mnem == "setpe" || mnem == "setpo" ||
            mnem == "jns" || mnem == "jp" || mnem == "jnp" || mnem == "jc" || mnem == "jnc") {
            static const std::map<std::string,uint8_t> cc={{"cmovns",0x49},{"cmovo",0x40},{"cmovno",0x41},{"cmovp",0x4A},{"cmovnp",0x4B},{"setnp",0x9B},{"setc",0x92},{"setnc",0x93},{"setpe",0x9A},{"setpo",0x9B},{"jns",0x89},{"jp",0x8A},{"jnp",0x8B},{"jc",0x82},{"jnc",0x83}};
            if(mnem.rfind("cmov",0)==0){size_t c=rest.find(',');if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}int d=regId(rest.substr(0,c)),r=regId(rest.substr(c+1));if(d<0||r<0){errorMsg=mnem+": bad reg";return false;}emit8(static_cast<uint8_t>(0x48|(d>=8?4:0)|(r>=8?1:0)));emit8(0x0F);emit8(cc.at(mnem));emit8(static_cast<uint8_t>(0xC0|((d&7)<<3)|(r&7)));continue;}
            if(mnem.rfind("set",0)==0){int id=regId(rest);if(id<0){errorMsg=mnem+": bad reg";return false;}if(id>=4)emit8(static_cast<uint8_t>(0x40|(id>=8?1:0)));emit8(0x0F);emit8(cc.at(mnem));emit8(static_cast<uint8_t>(0xC0|(id&7)));continue;}
            auto it=labels.find(rest);if(it==labels.end()){errorMsg="conditional jump requires an already-defined label: "+rest;return false;}emit8(0x0F);emit8(cc.at(mnem));int32_t rel=static_cast<int32_t>(it->second)-static_cast<int32_t>(code.size()+4);emit32(rel);continue;
        }

        if (mnem == "add_imm" || mnem == "or_imm" || mnem == "adc_imm" || mnem == "sbb_imm" ||
            mnem == "and_imm" || mnem == "sub_imm" || mnem == "xor_imm" || mnem == "cmp_imm" ||
            mnem == "test_imm" || mnem == "push_imm" || mnem == "imul_imm" || mnem == "shl1" ||
            mnem == "shr1" || mnem == "sar1" || mnem == "rol1") {
            if(mnem=="push_imm"){long v=std::strtol(rest.c_str(),nullptr,0);emit8(0x68);emit32((int32_t)v);continue;}
            size_t c=rest.find(','); if(c==std::string::npos && mnem!="shl1"&&mnem!="shr1"&&mnem!="sar1"&&mnem!="rol1"){errorMsg=mnem+": missing ','";return false;}
            std::string rs=(c==std::string::npos)?rest:rest.substr(0,c); int id=regId(rs);if(id<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="shl1"||mnem=="shr1"||mnem=="sar1"||mnem=="rol1"){int ext=mnem=="rol1"?0:mnem=="shl1"?4:mnem=="shr1"?5:7;emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0xD1);emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;}
            long v=std::strtol(rest.substr(c+1).c_str(),nullptr,0);emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));
            if(mnem=="test_imm"){emit8(0xF7);emit8(static_cast<uint8_t>(0xC0|(id&7)));emit32((int32_t)v);continue;}
            if(mnem=="imul_imm"){emit8(0x69);emit8(static_cast<uint8_t>(0xC0|((id&7)<<3)|(id&7)));emit32((int32_t)v);continue;}
            int ext=mnem=="add_imm"?0:mnem=="or_imm"?1:mnem=="adc_imm"?2:mnem=="sbb_imm"?3:mnem=="and_imm"?4:mnem=="sub_imm"?5:mnem=="xor_imm"?6:7;
            emit8(0x81);emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));emit32((int32_t)v);continue;
        }

        if (mnem == "movabs" || mnem == "push_imm8" || mnem == "add_imm8" || mnem == "or_imm8" ||
            mnem == "adc_imm8" || mnem == "sbb_imm8" || mnem == "and_imm8" || mnem == "sub_imm8" ||
            mnem == "xor_imm8" || mnem == "cmp_imm8" || mnem == "ror1" || mnem == "rcl1" ||
            mnem == "rcr1" || mnem == "sal1" || mnem == "dec1") {
            if(mnem=="push_imm8"){long v=std::strtol(rest.c_str(),nullptr,0);emit8(0x6A);emit8((uint8_t)v);continue;}
            if(mnem=="movabs"){size_t c=rest.find(',');if(c==std::string::npos){errorMsg="movabs: missing ','";return false;}int id=regId(rest.substr(0,c));if(id<0){errorMsg="movabs: bad reg";return false;}uint64_t v=std::strtoull(rest.substr(c+1).c_str(),nullptr,0);emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(static_cast<uint8_t>(0xB8+(id&7)));for(int i=0;i<8;++i)emit8((uint8_t)(v>>(8*i)));continue;}
            size_t c=rest.find(',');std::string rs=c==std::string::npos?rest:rest.substr(0,c);int id=regId(rs);if(id<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="ror1"||mnem=="rcl1"||mnem=="rcr1"||mnem=="sal1"||mnem=="dec1"){int ext=mnem=="ror1"?1:mnem=="rcl1"?2:mnem=="rcr1"?3:mnem=="sal1"?4:1;emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(mnem=="dec1"?0xFF:0xD1);emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;}
            if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}long v=std::strtol(rest.substr(c+1).c_str(),nullptr,0);int ext=mnem=="add_imm8"?0:mnem=="or_imm8"?1:mnem=="adc_imm8"?2:mnem=="sbb_imm8"?3:mnem=="and_imm8"?4:mnem=="sub_imm8"?5:mnem=="xor_imm8"?6:7;emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x83);emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));emit8((uint8_t)v);continue;
        }

        if (mnem == "lock_xadd" || mnem == "lock_cmpxchg" || mnem == "lock_add" || mnem == "lock_sub" ||
            mnem == "lock_and" || mnem == "lock_or" || mnem == "lock_xor" || mnem == "lock_inc" ||
            mnem == "lock_dec" || mnem == "lock_bts" || mnem == "lock_btr" || mnem == "lock_btc" ||
            mnem == "xchg_atomic" || mnem == "mfence2" || mnem == "sfence2") {
            if(mnem=="mfence2"){emit8(0x0F);emit8(0xAE);emit8(0xF0);continue;}if(mnem=="sfence2"){emit8(0x0F);emit8(0xAE);emit8(0xF8);continue;}
            size_t c=rest.find(',');int d=regId(c==std::string::npos?rest:rest.substr(0,c));int r=c==std::string::npos?-1:regId(rest.substr(c+1));if(d<0||(c!=std::string::npos&&r<0)){errorMsg=mnem+": bad reg";return false;}
            if(mnem!="xchg_atomic")emit8(0xF0);emit8(static_cast<uint8_t>(0x48|(r>=8?4:0)|(d>=8?1:0)));
            if(mnem=="lock_inc"||mnem=="lock_dec"){emit8(0xFF);emit8(static_cast<uint8_t>(0xC0|((mnem=="lock_dec")?8:0)|(d&7)));continue;}
            if(mnem=="lock_xadd"||mnem=="lock_cmpxchg"||mnem=="lock_bts"||mnem=="lock_btr"||mnem=="lock_btc"){emit8(0x0F);emit8(mnem=="lock_xadd"?0xC1:mnem=="lock_cmpxchg"?0xB1:mnem=="lock_bts"?0xAB:mnem=="lock_btr"?0xB3:0xBB);}
            else emit8(mnem=="xchg_atomic"?0x87:mnem=="lock_add"?0x01:mnem=="lock_sub"?0x29:mnem=="lock_and"?0x21:mnem=="lock_or"?0x09:0x31);
            emit8(static_cast<uint8_t>(0xC0|((r&7)<<3)|(d&7)));continue;
        }

        if (mnem == "mov_r8_imm" || mnem == "mov_r16_imm" || mnem == "mov_r32_imm" ||
            mnem == "add_r32" || mnem == "sub_r32" || mnem == "and_r32" || mnem == "or_r32" ||
            mnem == "xor_r32" || mnem == "cmp_r32" || mnem == "test_r32" || mnem == "inc_r32" ||
            mnem == "dec_r32" || mnem == "bswap32" || mnem == "movzx32_8" || mnem == "movsx32_8") {
            size_t c=rest.find(','); int d=regId(c==std::string::npos?rest:rest.substr(0,c)); if(d<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="inc_r32"||mnem=="dec_r32"){if(d>=8)emit8(0x41);emit8(0xFF);emit8(static_cast<uint8_t>(0xC0|((mnem=="dec_r32"?1:0)<<3)|(d&7)));continue;}
            if(mnem=="bswap32"){if(d>=8)emit8(0x41);emit8(0x0F);emit8(static_cast<uint8_t>(0xC8|(d&7)));continue;}
            if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}
            if(mnem=="mov_r8_imm"||mnem=="mov_r16_imm"||mnem=="mov_r32_imm"){long v=std::strtol(rest.substr(c+1).c_str(),nullptr,0);if(mnem=="mov_r16_imm")emit8(0x66);if(d>=8)emit8(0x41);emit8(static_cast<uint8_t>((mnem=="mov_r8_imm"?0xB0:0xB8)+(d&7)));if(mnem=="mov_r8_imm")emit8((uint8_t)v);else if(mnem=="mov_r16_imm"){emit8((uint8_t)v);emit8((uint8_t)(v>>8));}else emit32((int32_t)v);continue;}
            int r=regId(rest.substr(c+1));if(r<0){errorMsg=mnem+": bad reg";return false;}uint8_t rex=static_cast<uint8_t>(0x40|(r>=8?4:0)|(d>=8?1:0));if(rex!=0x40)emit8(rex);
            if(mnem=="movzx32_8"||mnem=="movsx32_8"){emit8(0x0F);emit8(mnem=="movzx32_8"?0xB6:0xBE);}else emit8(mnem=="add_r32"?0x01:mnem=="sub_r32"?0x29:mnem=="and_r32"?0x21:mnem=="or_r32"?0x09:mnem=="xor_r32"?0x31:mnem=="cmp_r32"?0x39:0x85);
            emit8(static_cast<uint8_t>(0xC0|((r&7)<<3)|(d&7)));continue;
        }

        if (mnem == "add_r16" || mnem == "sub_r16" || mnem == "and_r16" || mnem == "or_r16" ||
            mnem == "xor_r16" || mnem == "cmp_r16" || mnem == "test_r16" || mnem == "inc_r16" ||
            mnem == "dec_r16" || mnem == "add_r8" || mnem == "sub_r8" || mnem == "and_r8" ||
            mnem == "or_r8" || mnem == "xor_r8" || mnem == "cmp_r8") {
            size_t c=rest.find(',');int d=regId(c==std::string::npos?rest:rest.substr(0,c));if(d<0){errorMsg=mnem+": bad reg";return false;}
            bool w16=mnem.find("_r16")!=std::string::npos;if(w16)emit8(0x66);
            if(mnem=="inc_r16"||mnem=="dec_r16"){if(d>=8)emit8(0x41);emit8(0xFF);emit8(static_cast<uint8_t>(0xC0|((mnem=="dec_r16"?1:0)<<3)|(d&7)));continue;}
            if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}int r=regId(rest.substr(c+1));if(r<0){errorMsg=mnem+": bad reg";return false;}
            uint8_t rex=static_cast<uint8_t>(0x40|(r>=8?4:0)|(d>=8?1:0));if(rex!=0x40||(!w16&&(d>=4||r>=4)))emit8(rex);
            bool b8=mnem.find("_r8")!=std::string::npos;
            emit8(mnem.rfind("add",0)==0?(b8?0x00:0x01):mnem.rfind("sub",0)==0?(b8?0x28:0x29):mnem.rfind("and",0)==0?(b8?0x20:0x21):mnem.rfind("or",0)==0?(b8?0x08:0x09):mnem.rfind("xor",0)==0?(b8?0x30:0x31):mnem.rfind("cmp",0)==0?(b8?0x38:0x39):0x85);
            emit8(static_cast<uint8_t>(0xC0|((r&7)<<3)|(d&7)));continue;
        }

        if (mnem == "test_r8" || mnem == "inc_r8" || mnem == "dec_r8" || mnem == "movzx64_8" ||
            mnem == "movzx64_16" || mnem == "movsx64_8" || mnem == "movsx64_16" || mnem == "xchg_r8" ||
            mnem == "xchg_r16" || mnem == "xchg_r32" || mnem == "adc_r32" || mnem == "sbb_r32" ||
            mnem == "adc_r16" || mnem == "sbb_r16" || mnem == "adc_r8") {
            size_t c=rest.find(',');int d=regId(c==std::string::npos?rest:rest.substr(0,c));if(d<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="inc_r8"||mnem=="dec_r8"){uint8_t rex=static_cast<uint8_t>(0x40|(d>=8?1:0));if(d>=4)emit8(rex);emit8(0xFE);emit8(static_cast<uint8_t>(0xC0|((mnem=="dec_r8"?1:0)<<3)|(d&7)));continue;}
            if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}int r=regId(rest.substr(c+1));if(r<0){errorMsg=mnem+": bad reg";return false;}
            bool w16=mnem.find("_r16")!=std::string::npos;if(w16)emit8(0x66);bool wide=mnem.find("64")!=std::string::npos;uint8_t rex=static_cast<uint8_t>((wide?0x48:0x40)|(r>=8?1:0)|(d>=8?4:0));if(wide||rex!=0x40||mnem.find("_r8")!=std::string::npos&&(d>=4||r>=4))emit8(rex);
            if(mnem.rfind("movzx",0)==0||mnem.rfind("movsx",0)==0){emit8(0x0F);emit8(mnem.rfind("movzx",0)==0?(mnem.find("_16")!=std::string::npos?0xB7:0xB6):(mnem.find("_16")!=std::string::npos?0xBF:0xBE));}
            else emit8(mnem.rfind("xchg",0)==0?(mnem.find("_r8")!=std::string::npos?0x86:0x87):mnem.rfind("adc",0)==0?(mnem.find("_r8")!=std::string::npos?0x10:0x11):mnem.find("_r8")!=std::string::npos?0x18:0x19);
            emit8(static_cast<uint8_t>(0xC0|((d&7)<<3)|(r&7)));continue;
        }
        if (mnem == "mov") {
            size_t comma = rest.find(',');
            if (comma == std::string::npos) { errorMsg = "mov: missing ','"; return false; }
            std::string r = rest.substr(0, comma);
            std::string imm = rest.substr(comma + 1);
            int id = regId(r);
            if (id < 0) { errorMsg = "mov: bad reg " + r; return false; }
            char* immEnd=nullptr; long long v=std::strtoll(imm.c_str(),&immEnd,0);
            if(!immEnd || *immEnd!='\0'){errorMsg="mov: invalid immediate "+imm;return false;}
            // REX.W C7 /0 id32 (mov r64, imm32 sign-extended)
            // REX.W + optional B bit must precede the opcode.  The previous
            // implementation patched code[size-4] after emitting imm32, which
            // corrupts the low immediate byte for r8-r15.
            emit8(static_cast<uint8_t>(0x48 | (id >= 8 ? 0x01 : 0x00)));
            emit8(0xC7); emit8(static_cast<uint8_t>(0xC0 | (id & 7))); emit32((int32_t)v);
            continue;
        }
        if (mnem == "xor") {
            size_t comma = rest.find(',');
            if (comma == std::string::npos) { errorMsg = "xor: missing ','"; return false; }
            int a1 = regId(rest.substr(0, comma));
            int b1 = regId(rest.substr(comma + 1));
            if (a1 < 0 || b1 < 0) { errorMsg = "xor: bad reg"; return false; }
            // xor r/m64,r64: destination is r/m (REX.B), source is reg
            // (REX.R). Preserve both extension bits for r8-r15.
            const uint8_t rex = static_cast<uint8_t>(0x48 |
                (b1 >= 8 ? 0x04 : 0x00) | (a1 >= 8 ? 0x01 : 0x00));
            emit8(rex); emit8(0x31);
            emit8(static_cast<uint8_t>(0xC0 | ((a1 & 7) << 3) | (b1 & 7)));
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

// ---- AssembleToCOFF: real AMD64 COFF object emitter (Batch 213) -----------
bool AssembleToCOFF(const std::string& source, const std::wstring& outputObjPath,
                    std::string& errorMsg) {
    errorMsg.clear();
    struct Fixup { size_t pos; std::string label; };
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
    size_t pos = 0; const size_t n = source.size();
    while (pos < n) {
        size_t eol = source.find('\n', pos); if (eol==std::string::npos) eol=n;
        std::string line = source.substr(pos, eol-pos); pos = eol+1;
        size_t c = line.find(';'); if (c!=std::string::npos) line=line.substr(0,c);
        c = line.find("//"); if (c!=std::string::npos) line=line.substr(0,c);
        size_t a = line.find_first_not_of(" \t\r"); if (a==std::string::npos) continue;
        size_t b = line.find_last_not_of(" \t\r"); line = line.substr(a, b-a+1);
        if (line.empty()) continue;
        if (line.back()==':') {
            const std::string label=line.substr(0,line.size()-1);
            if(labels.find(label)!=labels.end()){errorMsg="duplicate label: "+label;return false;}
            labels[label]=code.size(); continue;
        }
        size_t sp = line.find_first_of(" \t");
        std::string mnem = (sp==std::string::npos)?line:line.substr(0,sp);
        std::string rest = (sp==std::string::npos)?"":line.substr(sp+1);
        const size_t ra=rest.find_first_not_of(" \t"); if(ra!=std::string::npos) rest=rest.substr(ra);
        if (mnem=="ret"){ emit8(0xC3); continue;}
        if (mnem=="nop"){ emit8(0x90); continue;}
        if (mnem=="int3"){ emit8(0xCC); continue;}
        if (mnem=="clc"){ emit8(0xF8); continue;}
        if (mnem=="stc"){ emit8(0xF9); continue;}
        if (mnem=="cld"){ emit8(0xFC); continue;}
        if (mnem=="std"){ emit8(0xFD); continue;}
        if (mnem=="cli"){ emit8(0xFA); continue;}
        if (mnem=="sti"){ emit8(0xFB); continue;}
        if (mnem=="hlt"){ emit8(0xF4); continue;}
        if (mnem=="leave"){ emit8(0xC9); continue;}
        if (mnem=="pushfq"){ emit8(0x9C); continue;}
        if (mnem=="popfq"){ emit8(0x9D); continue;}
        if (mnem=="syscall"){ emit8(0x0F); emit8(0x05); continue;}
        if (mnem=="ud2"){ emit8(0x0F); emit8(0x0B); continue;}
        if (mnem=="pause"){ emit8(0xF3); emit8(0x90); continue;}
        if (mnem=="cpuid"){ emit8(0x0F); emit8(0xA2); continue;}
        if (mnem=="rdtsc"){ emit8(0x0F); emit8(0x31); continue;}
        if (mnem=="rdtscp"){ emit8(0x0F); emit8(0x01); emit8(0xF9); continue;}
        if (mnem=="lfence"){ emit8(0x0F); emit8(0xAE); emit8(0xE8); continue;}
        if (mnem=="mfence"){ emit8(0x0F); emit8(0xAE); emit8(0xF0); continue;}
        if (mnem=="sfence"){ emit8(0x0F); emit8(0xAE); emit8(0xF8); continue;}
        if (mnem=="cqo"){ emit8(0x48); emit8(0x99); continue;}
        if (mnem=="cdq"){ emit8(0x99); continue;}
        if (mnem=="lahf"){ emit8(0x9F); continue;}
        if (mnem=="sahf"){ emit8(0x9E); continue;}
        if (mnem=="sysret"){ emit8(0x48); emit8(0x0F); emit8(0x07); continue;}
        if (mnem=="swapgs"){ emit8(0x0F); emit8(0x01); emit8(0xF8); continue;}
        if (mnem=="xlatb"){ emit8(0xD7); continue;}
        if (mnem=="lodsb"){ emit8(0xAC); continue;}
        if (mnem=="stosb"){ emit8(0xAA); continue;}
        if (mnem=="movsb"){ emit8(0xA4); continue;}
        if (mnem=="movsw"){ emit8(0x66); emit8(0xA5); continue;}
        if (mnem=="movsd"){ emit8(0xA5); continue;}
        if (mnem=="movsq"){ emit8(0x48); emit8(0xA5); continue;}
        if (mnem=="cmpsb"){ emit8(0xA6); continue;}
        if (mnem=="cmpsw"){ emit8(0x66); emit8(0xA7); continue;}
        if (mnem=="cmpsd"){ emit8(0xA7); continue;}
        if (mnem=="cmpsq"){ emit8(0x48); emit8(0xA7); continue;}
        if (mnem=="scasb"){ emit8(0xAE); continue;}
        if (mnem=="scasw"){ emit8(0x66); emit8(0xAF); continue;}
        if (mnem=="scasd"){ emit8(0xAF); continue;}
        if (mnem=="scasq"){ emit8(0x48); emit8(0xAF); continue;}
        if (mnem=="lodsw"){ emit8(0x66); emit8(0xAD); continue;}
        if (mnem=="lodsd"){ emit8(0xAD); continue;}
        if (mnem=="lodsq"){ emit8(0x48); emit8(0xAD); continue;}
        if (mnem=="rep_movsb"){ emit8(0xF3); emit8(0xA4); continue;}
        if (mnem=="rep_stosb"){ emit8(0xF3); emit8(0xAA); continue;}
        if (mnem=="rep_movsq"){ emit8(0xF3); emit8(0x48); emit8(0xA5); continue;}
        if (mnem=="rep_movsw"){ emit8(0xF3); emit8(0x66); emit8(0xA5); continue;}
        if (mnem=="rep_movsd"){ emit8(0xF3); emit8(0xA5); continue;}
        if (mnem=="rep_stosw"){ emit8(0xF3); emit8(0x66); emit8(0xAB); continue;}
        if (mnem=="rep_stosd"){ emit8(0xF3); emit8(0xAB); continue;}
        if (mnem=="rep_stosq"){ emit8(0xF3); emit8(0x48); emit8(0xAB); continue;}
        if (mnem=="repe_cmpsb"){ emit8(0xF3); emit8(0xA6); continue;}
        if (mnem=="repe_cmpsw"){ emit8(0xF3); emit8(0x66); emit8(0xA7); continue;}
        if (mnem=="repe_cmpsd"){ emit8(0xF3); emit8(0xA7); continue;}
        if (mnem=="repe_cmpsq"){ emit8(0xF3); emit8(0x48); emit8(0xA7); continue;}
        if (mnem=="repne_cmpsb"){ emit8(0xF2); emit8(0xA6); continue;}
        if (mnem=="repne_cmpsw"){ emit8(0xF2); emit8(0x66); emit8(0xA7); continue;}
        if (mnem=="repne_cmpsd"){ emit8(0xF2); emit8(0xA7); continue;}
        if (mnem=="repne_cmpsq"){ emit8(0xF2); emit8(0x48); emit8(0xA7); continue;}
        if (mnem=="repe_scasb"){ emit8(0xF3); emit8(0xAE); continue;}
        if (mnem=="repne_scasb"){ emit8(0xF2); emit8(0xAE); continue;}
        if (mnem=="repe_scasw"){ emit8(0xF3); emit8(0x66); emit8(0xAF); continue;}
        if (mnem=="repe_scasd"){ emit8(0xF3); emit8(0xAF); continue;}
        if (mnem=="repe_scasq"){ emit8(0xF3); emit8(0x48); emit8(0xAF); continue;}
        if (mnem=="repne_scasw"){ emit8(0xF2); emit8(0x66); emit8(0xAF); continue;}
        if (mnem=="repne_scasd"){ emit8(0xF2); emit8(0xAF); continue;}
        if (mnem=="repne_scasq"){ emit8(0xF2); emit8(0x48); emit8(0xAF); continue;}
        if (mnem=="stosw"){ emit8(0x66); emit8(0xAB); continue;}
        if (mnem=="stosd"){ emit8(0xAB); continue;}
        if (mnem=="stosq"){ emit8(0x48); emit8(0xAB); continue;}
        if (mnem=="insb"){ emit8(0x6C); continue;}
        if (mnem=="insw"){ emit8(0x66); emit8(0x6D); continue;}
        if (mnem=="insd"){ emit8(0x6D); continue;}
        if (mnem=="outsb"){ emit8(0x6E); continue;}
        if (mnem=="outsw"){ emit8(0x66); emit8(0x6F); continue;}
        if (mnem=="outsd"){ emit8(0x6F); continue;}
        if (mnem=="rep_insb"){ emit8(0xF3); emit8(0x6C); continue;}
        if (mnem=="rep_insw"){ emit8(0xF3); emit8(0x66); emit8(0x6D); continue;}
        if (mnem=="rep_insd"){ emit8(0xF3); emit8(0x6D); continue;}
        if (mnem=="rep_outsb"){ emit8(0xF3); emit8(0x6E); continue;}
        if (mnem=="rep_outsw"){ emit8(0xF3); emit8(0x66); emit8(0x6F); continue;}
        if (mnem=="rep_outsd"){ emit8(0xF3); emit8(0x6F); continue;}
        if (mnem=="push_rax"){ emit8(0x50); continue;}
        if (mnem=="push_rcx"){ emit8(0x51); continue;}
        if (mnem=="push_rdx"){ emit8(0x52); continue;}
        if (mnem=="push_rbx"){ emit8(0x53); continue;}
        if (mnem=="pop_rax"){ emit8(0x58); continue;}
        if (mnem=="pop_rcx"){ emit8(0x59); continue;}
        if (mnem=="pop_rdx"){ emit8(0x5A); continue;}
        if (mnem=="pop_rbx"){ emit8(0x5B); continue;}
        if (mnem=="iretq"){ emit8(0x48); emit8(0xCF); continue;}

        if (mnem=="push"){
            int id = regId(rest); if (id < 0){ errorMsg = "push: bad reg"; return false;}
            if (id >= 8) emit8(0x41); emit8(static_cast<uint8_t>(0x50 + (id & 7))); continue;
        }
        if (mnem=="pop"){
            int id = regId(rest); if (id < 0){ errorMsg = "pop: bad reg"; return false;}
            if (id >= 8) emit8(0x41); emit8(static_cast<uint8_t>(0x58 + (id & 7))); continue;
        }
        if (mnem=="inc" || mnem=="dec"){
            int id = regId(rest); if (id < 0){ errorMsg = mnem + ": bad reg"; return false;}
            emit8(static_cast<uint8_t>(0x48 | (id >= 8 ? 1 : 0))); emit8(0xFF);
            emit8(static_cast<uint8_t>(0xC0 | ((mnem=="dec" ? 1 : 0) << 3) | (id & 7))); continue;
        }
        if (mnem=="jmp"||mnem=="call") {
            emit8(mnem=="call"?0xE8:0xE9);
            fixups.push_back(Fixup{code.size(), rest}); emit32(0); continue;
        }

        if (mnem=="add" || mnem=="sub" || mnem=="and" || mnem=="or" || mnem=="cmp"){
            size_t comma = rest.find(','); if (comma == std::string::npos){ errorMsg = mnem + ": missing ','"; return false;}
            int dst = regId(rest.substr(0, comma)), src = regId(rest.substr(comma + 1));
            if (dst < 0 || src < 0){ errorMsg = mnem + ": bad reg"; return false;}
            uint8_t op = mnem=="add"?0x01:mnem=="or"?0x09:mnem=="and"?0x21:mnem=="sub"?0x29:0x39;
            emit8(static_cast<uint8_t>(0x48 | (src >= 8 ? 4 : 0) | (dst >= 8 ? 1 : 0)));
            emit8(op); emit8(static_cast<uint8_t>(0xC0 | ((src & 7) << 3) | (dst & 7))); continue;
        }
        if (mnem=="test" || mnem=="xchg"){
            size_t comma = rest.find(','); if (comma == std::string::npos){ errorMsg = mnem + ": missing ','"; return false;}
            int dst = regId(rest.substr(0, comma)), src = regId(rest.substr(comma + 1));
            if (dst < 0 || src < 0){ errorMsg = mnem + ": bad reg"; return false;}
            emit8(static_cast<uint8_t>(0x48 | (src >= 8 ? 4 : 0) | (dst >= 8 ? 1 : 0)));
            emit8(mnem=="test"?0x85:0x87); emit8(static_cast<uint8_t>(0xC0 | ((src & 7) << 3) | (dst & 7))); continue;
        }
        if (mnem=="not" || mnem=="neg" || mnem=="mul" || mnem=="imul1" || mnem=="div" || mnem=="idiv"){
            int id = regId(rest); if (id < 0){ errorMsg = mnem + ": bad reg"; return false;}
            int ext = mnem=="not"?2:mnem=="neg"?3:mnem=="mul"?4:mnem=="imul1"?5:mnem=="div"?6:7;
            emit8(static_cast<uint8_t>(0x48 | (id >= 8 ? 1 : 0))); emit8(0xF7);
            emit8(static_cast<uint8_t>(0xC0 | (ext << 3) | (id & 7))); continue;
        }

        if (mnem=="shl" || mnem=="sal" || mnem=="shr" || mnem=="sar" ||
            mnem=="rol" || mnem=="ror" || mnem=="rcl" || mnem=="rcr"){
            size_t comma = rest.find(','); if (comma == std::string::npos){ errorMsg = mnem + ": missing count"; return false;}
            int id = regId(rest.substr(0, comma)); if (id < 0){ errorMsg = mnem + ": bad reg"; return false;}
            long count = std::strtol(rest.substr(comma + 1).c_str(), nullptr, 0);
            int ext = mnem=="rol"?0:mnem=="ror"?1:mnem=="rcl"?2:mnem=="rcr"?3:(mnem=="shl"||mnem=="sal")?4:mnem=="shr"?5:7;
            emit8(static_cast<uint8_t>(0x48 | (id >= 8 ? 1 : 0))); emit8(0xC1);
            emit8(static_cast<uint8_t>(0xC0 | (ext << 3) | (id & 7))); emit8(static_cast<uint8_t>(count)); continue;
        }
        if (mnem=="bswap"){
            int id=regId(rest); if(id<0){errorMsg="bswap: bad reg";return false;}
            emit8(static_cast<uint8_t>(0x48 | (id>=8?1:0))); emit8(0x0F); emit8(static_cast<uint8_t>(0xC8+(id&7))); continue;
        }
        if (mnem=="bsf" || mnem=="bsr" || mnem=="popcnt" || mnem=="lzcnt" || mnem=="tzcnt"){
            size_t comma=rest.find(','); if(comma==std::string::npos){errorMsg=mnem+": missing ','";return false;}
            int dst=regId(rest.substr(0,comma)), src=regId(rest.substr(comma+1)); if(dst<0||src<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="popcnt" || mnem=="lzcnt" || mnem=="tzcnt") emit8(0xF3);
            emit8(static_cast<uint8_t>(0x48 | (dst>=8?4:0) | (src>=8?1:0))); emit8(0x0F);
            emit8(mnem=="bsf"?0xBC:mnem=="bsr"?0xBD:mnem=="tzcnt"?0xBC:mnem=="lzcnt"?0xBD:0xB8);
            emit8(static_cast<uint8_t>(0xC0|((dst&7)<<3)|(src&7))); continue;
        }
        if (mnem=="cmc"){ emit8(0xF5); continue;}

        if (mnem=="je" || mnem=="jz" || mnem=="jne" || mnem=="jnz" ||
            mnem=="ja" || mnem=="jae" || mnem=="jb" || mnem=="jbe" ||
            mnem=="jg" || mnem=="jge" || mnem=="jl" || mnem=="jle" ||
            mnem=="jo" || mnem=="jno" || mnem=="js"){
            static const std::map<std::string,uint8_t> cc = {
                {"je",0x84},{"jz",0x84},{"jne",0x85},{"jnz",0x85},{"ja",0x87},{"jae",0x83},
                {"jb",0x82},{"jbe",0x86},{"jg",0x8F},{"jge",0x8D},{"jl",0x8C},{"jle",0x8E},
                {"jo",0x80},{"jno",0x81},{"js",0x88}};
            auto it=labels.find(rest); if(it==labels.end()){errorMsg="conditional jump requires an already-defined label: "+rest;return false;}
            emit8(0x0F); emit8(cc.at(mnem)); int32_t rel=static_cast<int32_t>(it->second)-static_cast<int32_t>(code.size()+4); emit32(rel); continue;
        }

        if (mnem=="adc" || mnem=="sbb" || mnem=="mov_rr" || mnem=="lea_rr" ||
            mnem=="cmove" || mnem=="cmovne" || mnem=="cmova" || mnem=="cmovae" ||
            mnem=="cmovb" || mnem=="cmovbe" || mnem=="cmovg" || mnem=="cmovge" ||
            mnem=="cmovl" || mnem=="cmovle" || mnem=="cmovs"){
            size_t comma=rest.find(','); if(comma==std::string::npos){errorMsg=mnem+": missing ','";return false;}
            int dst=regId(rest.substr(0,comma)),src=regId(rest.substr(comma+1)); if(dst<0||src<0){errorMsg=mnem+": bad reg";return false;}
            uint8_t rex=static_cast<uint8_t>(0x48|(src>=8?4:0)|(dst>=8?1:0)); emit8(rex);
            if(mnem=="adc"||mnem=="sbb"||mnem=="mov_rr"||mnem=="lea_rr"){
                emit8(mnem=="adc"?0x11:mnem=="sbb"?0x19:mnem=="mov_rr"?0x89:0x8D);
            } else {
                static const std::map<std::string,uint8_t> cc={{"cmove",0x44},{"cmovne",0x45},{"cmova",0x47},{"cmovae",0x43},{"cmovb",0x42},{"cmovbe",0x46},{"cmovg",0x4F},{"cmovge",0x4D},{"cmovl",0x4C},{"cmovle",0x4E},{"cmovs",0x48}};
                emit8(0x0F); emit8(cc.at(mnem));
            }
            emit8(static_cast<uint8_t>(0xC0|((src&7)<<3)|(dst&7))); continue;
        }

        if (mnem=="sete" || mnem=="setne" || mnem=="seta" || mnem=="setae" ||
            mnem=="setb" || mnem=="setbe" || mnem=="setg" || mnem=="setge" ||
            mnem=="setl" || mnem=="setle" || mnem=="sets" || mnem=="setns" ||
            mnem=="seto" || mnem=="setno" || mnem=="setp"){
            int id=regId(rest); if(id<0){errorMsg=mnem+": bad reg";return false;}
            static const std::map<std::string,uint8_t> cc={{"sete",0x94},{"setne",0x95},{"seta",0x97},{"setae",0x93},{"setb",0x92},{"setbe",0x96},{"setg",0x9F},{"setge",0x9D},{"setl",0x9C},{"setle",0x9E},{"sets",0x98},{"setns",0x99},{"seto",0x90},{"setno",0x91},{"setp",0x9A}};
            if(id>=4) emit8(static_cast<uint8_t>(0x40|(id>=8?1:0)));
            emit8(0x0F); emit8(cc.at(mnem)); emit8(static_cast<uint8_t>(0xC0|(id&7))); continue;
        }

        if (mnem=="bt" || mnem=="btc" || mnem=="btr" || mnem=="bts" ||
            mnem=="xadd" || mnem=="cmpxchg" || mnem=="movzx8" || mnem=="movzx16" ||
            mnem=="movsx8" || mnem=="movsx16" || mnem=="movsxd" || mnem=="imul" ||
            mnem=="shld" || mnem=="shrd" || mnem=="crc32"){
            size_t comma=rest.find(','); if(comma==std::string::npos){errorMsg=mnem+": missing ','";return false;}
            int dst=regId(rest.substr(0,comma)),src=regId(rest.substr(comma+1)); if(dst<0||src<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="crc32") emit8(0xF2);
            emit8(static_cast<uint8_t>(0x48|(dst>=8?4:0)|(src>=8?1:0)));
            if(mnem=="movsxd"){emit8(0x63);}
            else {emit8(0x0F); emit8(mnem=="bt"?0xA3:mnem=="btc"?0xBB:mnem=="btr"?0xB3:mnem=="bts"?0xAB:mnem=="xadd"?0xC1:mnem=="cmpxchg"?0xB1:mnem=="movzx8"?0xB6:mnem=="movzx16"?0xB7:mnem=="movsx8"?0xBE:mnem=="movsx16"?0xBF:mnem=="imul"?0xAF:mnem=="shld"?0xA5:mnem=="shrd"?0xAD:0xF1);}
            emit8(static_cast<uint8_t>(0xC0|((dst&7)<<3)|(src&7))); continue;
        }

        if (mnem=="prefetchnta" || mnem=="prefetcht0" || mnem=="prefetcht1" || mnem=="prefetcht2" ||
            mnem=="clflush" || mnem=="clflushopt" || mnem=="clwb" || mnem=="rdfsbase" ||
            mnem=="rdgsbase" || mnem=="wrfsbase" || mnem=="wrgsbase" || mnem=="rdrand" ||
            mnem=="rdseed" || mnem=="rdpid" || mnem=="serialize"){
            if(mnem=="serialize"){emit8(0x0F);emit8(0x01);emit8(0xE8);continue;}
            int id=regId(rest); if(id<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="rdrand"||mnem=="rdseed"){emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0xC7);emit8(static_cast<uint8_t>((mnem=="rdrand"?0xF0:0xF8)|(id&7)));continue;}
            if(mnem=="rdpid"){emit8(0xF3);emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0xC7);emit8(static_cast<uint8_t>(0xF8|(id&7)));continue;}
            if(mnem=="rdfsbase"||mnem=="rdgsbase"||mnem=="wrfsbase"||mnem=="wrgsbase"){emit8(0xF3);emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0xAE);int ext=mnem=="rdfsbase"?0:mnem=="rdgsbase"?1:mnem=="wrfsbase"?2:3;emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;}
            emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0x18);
            int ext=mnem=="prefetchnta"?0:mnem=="prefetcht0"?1:mnem=="prefetcht1"?2:mnem=="prefetcht2"?3:mnem=="clflush"?7:mnem=="clflushopt"?7:6;
            emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;
        }

        if (mnem=="xgetbv" || mnem=="xsetbv" || mnem=="invd" || mnem=="wbinvd" ||
            mnem=="monitor" || mnem=="mwait" || mnem=="clac" || mnem=="stac" ||
            mnem=="xsave" || mnem=="xrstor" || mnem=="xsaveopt" || mnem=="xsaves" ||
            mnem=="xrstors" || mnem=="fxsave" || mnem=="fxrstor"){
            if(mnem=="xgetbv"){emit8(0x0F);emit8(0x01);emit8(0xD0);continue;}
            if(mnem=="xsetbv"){emit8(0x0F);emit8(0x01);emit8(0xD1);continue;}
            if(mnem=="invd"){emit8(0x0F);emit8(0x08);continue;} if(mnem=="wbinvd"){emit8(0x0F);emit8(0x09);continue;}
            if(mnem=="monitor"){emit8(0x0F);emit8(0x01);emit8(0xC8);continue;} if(mnem=="mwait"){emit8(0x0F);emit8(0x01);emit8(0xC9);continue;}
            if(mnem=="clac"){emit8(0x0F);emit8(0x01);emit8(0xCA);continue;} if(mnem=="stac"){emit8(0x0F);emit8(0x01);emit8(0xCB);continue;}
            int id=regId(rest);if(id<0){errorMsg=mnem+": bad reg";return false;} emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x0F);emit8(0xAE);
            int ext=mnem=="fxsave"?0:mnem=="fxrstor"?1:mnem=="xsave"?4:mnem=="xrstor"?5:mnem=="xsaveopt"?6:mnem=="xsaves"?4:5;
            if(mnem=="xsaves"||mnem=="xrstors")emit8(0x0F);
            emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;
        }

        if (mnem=="cmovns" || mnem=="cmovo" || mnem=="cmovno" || mnem=="cmovp" || mnem=="cmovnp" ||
            mnem=="setnp" || mnem=="setc" || mnem=="setnc" || mnem=="setpe" || mnem=="setpo" ||
            mnem=="jns" || mnem=="jp" || mnem=="jnp" || mnem=="jc" || mnem=="jnc"){
            static const std::map<std::string,uint8_t> cc={{"cmovns",0x49},{"cmovo",0x40},{"cmovno",0x41},{"cmovp",0x4A},{"cmovnp",0x4B},{"setnp",0x9B},{"setc",0x92},{"setnc",0x93},{"setpe",0x9A},{"setpo",0x9B},{"jns",0x89},{"jp",0x8A},{"jnp",0x8B},{"jc",0x82},{"jnc",0x83}};
            if(mnem.rfind("cmov",0)==0){size_t c=rest.find(',');if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}int d=regId(rest.substr(0,c)),r=regId(rest.substr(c+1));if(d<0||r<0){errorMsg=mnem+": bad reg";return false;}emit8(static_cast<uint8_t>(0x48|(d>=8?4:0)|(r>=8?1:0)));emit8(0x0F);emit8(cc.at(mnem));emit8(static_cast<uint8_t>(0xC0|((d&7)<<3)|(r&7)));continue;}
            if(mnem.rfind("set",0)==0){int id=regId(rest);if(id<0){errorMsg=mnem+": bad reg";return false;}if(id>=4)emit8(static_cast<uint8_t>(0x40|(id>=8?1:0)));emit8(0x0F);emit8(cc.at(mnem));emit8(static_cast<uint8_t>(0xC0|(id&7)));continue;}
            auto it=labels.find(rest);if(it==labels.end()){errorMsg="conditional jump requires an already-defined label: "+rest;return false;}emit8(0x0F);emit8(cc.at(mnem));int32_t rel=static_cast<int32_t>(it->second)-static_cast<int32_t>(code.size()+4);emit32(rel);continue;
        }

        if (mnem=="add_imm" || mnem=="or_imm" || mnem=="adc_imm" || mnem=="sbb_imm" ||
            mnem=="and_imm" || mnem=="sub_imm" || mnem=="xor_imm" || mnem=="cmp_imm" ||
            mnem=="test_imm" || mnem=="push_imm" || mnem=="imul_imm" || mnem=="shl1" ||
            mnem=="shr1" || mnem=="sar1" || mnem=="rol1"){
            if(mnem=="push_imm"){long v=std::strtol(rest.c_str(),nullptr,0);emit8(0x68);emit32((int32_t)v);continue;}
            size_t c=rest.find(','); if(c==std::string::npos && mnem!="shl1"&&mnem!="shr1"&&mnem!="sar1"&&mnem!="rol1"){errorMsg=mnem+": missing ','";return false;}
            std::string rs=(c==std::string::npos)?rest:rest.substr(0,c); int id=regId(rs);if(id<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="shl1"||mnem=="shr1"||mnem=="sar1"||mnem=="rol1"){int ext=mnem=="rol1"?0:mnem=="shl1"?4:mnem=="shr1"?5:7;emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0xD1);emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;}
            long v=std::strtol(rest.substr(c+1).c_str(),nullptr,0);emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));
            if(mnem=="test_imm"){emit8(0xF7);emit8(static_cast<uint8_t>(0xC0|(id&7)));emit32((int32_t)v);continue;}
            if(mnem=="imul_imm"){emit8(0x69);emit8(static_cast<uint8_t>(0xC0|((id&7)<<3)|(id&7)));emit32((int32_t)v);continue;}
            int ext=mnem=="add_imm"?0:mnem=="or_imm"?1:mnem=="adc_imm"?2:mnem=="sbb_imm"?3:mnem=="and_imm"?4:mnem=="sub_imm"?5:mnem=="xor_imm"?6:7;
            emit8(0x81);emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));emit32((int32_t)v);continue;
        }

        if (mnem=="movabs" || mnem=="push_imm8" || mnem=="add_imm8" || mnem=="or_imm8" ||
            mnem=="adc_imm8" || mnem=="sbb_imm8" || mnem=="and_imm8" || mnem=="sub_imm8" ||
            mnem=="xor_imm8" || mnem=="cmp_imm8" || mnem=="ror1" || mnem=="rcl1" ||
            mnem=="rcr1" || mnem=="sal1" || mnem=="dec1"){
            if(mnem=="push_imm8"){long v=std::strtol(rest.c_str(),nullptr,0);emit8(0x6A);emit8((uint8_t)v);continue;}
            if(mnem=="movabs"){size_t c=rest.find(',');if(c==std::string::npos){errorMsg="movabs: missing ','";return false;}int id=regId(rest.substr(0,c));if(id<0){errorMsg="movabs: bad reg";return false;}uint64_t v=std::strtoull(rest.substr(c+1).c_str(),nullptr,0);emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(static_cast<uint8_t>(0xB8+(id&7)));for(int i=0;i<8;++i)emit8((uint8_t)(v>>(8*i)));continue;}
            size_t c=rest.find(',');std::string rs=c==std::string::npos?rest:rest.substr(0,c);int id=regId(rs);if(id<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="ror1"||mnem=="rcl1"||mnem=="rcr1"||mnem=="sal1"||mnem=="dec1"){int ext=mnem=="ror1"?1:mnem=="rcl1"?2:mnem=="rcr1"?3:mnem=="sal1"?4:1;emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(mnem=="dec1"?0xFF:0xD1);emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));continue;}
            if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}long v=std::strtol(rest.substr(c+1).c_str(),nullptr,0);int ext=mnem=="add_imm8"?0:mnem=="or_imm8"?1:mnem=="adc_imm8"?2:mnem=="sbb_imm8"?3:mnem=="and_imm8"?4:mnem=="sub_imm8"?5:mnem=="xor_imm8"?6:7;emit8(static_cast<uint8_t>(0x48|(id>=8?1:0)));emit8(0x83);emit8(static_cast<uint8_t>(0xC0|(ext<<3)|(id&7)));emit8((uint8_t)v);continue;
        }

        if (mnem=="lock_xadd" || mnem=="lock_cmpxchg" || mnem=="lock_add" || mnem=="lock_sub" ||
            mnem=="lock_and" || mnem=="lock_or" || mnem=="lock_xor" || mnem=="lock_inc" ||
            mnem=="lock_dec" || mnem=="lock_bts" || mnem=="lock_btr" || mnem=="lock_btc" ||
            mnem=="xchg_atomic" || mnem=="mfence2" || mnem=="sfence2"){
            if(mnem=="mfence2"){emit8(0x0F);emit8(0xAE);emit8(0xF0);continue;}if(mnem=="sfence2"){emit8(0x0F);emit8(0xAE);emit8(0xF8);continue;}
            size_t c=rest.find(',');int d=regId(c==std::string::npos?rest:rest.substr(0,c));int r=c==std::string::npos?-1:regId(rest.substr(c+1));if(d<0||(c!=std::string::npos&&r<0)){errorMsg=mnem+": bad reg";return false;}
            if(mnem!="xchg_atomic")emit8(0xF0);emit8(static_cast<uint8_t>(0x48|(r>=8?4:0)|(d>=8?1:0)));
            if(mnem=="lock_inc"||mnem=="lock_dec"){emit8(0xFF);emit8(static_cast<uint8_t>(0xC0|((mnem=="lock_dec")?8:0)|(d&7)));continue;}
            if(mnem=="lock_xadd"||mnem=="lock_cmpxchg"||mnem=="lock_bts"||mnem=="lock_btr"||mnem=="lock_btc"){emit8(0x0F);emit8(mnem=="lock_xadd"?0xC1:mnem=="lock_cmpxchg"?0xB1:mnem=="lock_bts"?0xAB:mnem=="lock_btr"?0xB3:0xBB);}
            else emit8(mnem=="xchg_atomic"?0x87:mnem=="lock_add"?0x01:mnem=="lock_sub"?0x29:mnem=="lock_and"?0x21:mnem=="lock_or"?0x09:0x31);
            emit8(static_cast<uint8_t>(0xC0|((r&7)<<3)|(d&7)));continue;
        }

        if (mnem=="mov_r8_imm" || mnem=="mov_r16_imm" || mnem=="mov_r32_imm" ||
            mnem=="add_r32" || mnem=="sub_r32" || mnem=="and_r32" || mnem=="or_r32" ||
            mnem=="xor_r32" || mnem=="cmp_r32" || mnem=="test_r32" || mnem=="inc_r32" ||
            mnem=="dec_r32" || mnem=="bswap32" || mnem=="movzx32_8" || mnem=="movsx32_8"){
            size_t c=rest.find(','); int d=regId(c==std::string::npos?rest:rest.substr(0,c)); if(d<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="inc_r32"||mnem=="dec_r32"){if(d>=8)emit8(0x41);emit8(0xFF);emit8(static_cast<uint8_t>(0xC0|((mnem=="dec_r32"?1:0)<<3)|(d&7)));continue;}
            if(mnem=="bswap32"){if(d>=8)emit8(0x41);emit8(0x0F);emit8(static_cast<uint8_t>(0xC8|(d&7)));continue;}
            if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}
            if(mnem=="mov_r8_imm"||mnem=="mov_r16_imm"||mnem=="mov_r32_imm"){long v=std::strtol(rest.substr(c+1).c_str(),nullptr,0);if(mnem=="mov_r16_imm")emit8(0x66);if(d>=8)emit8(0x41);emit8(static_cast<uint8_t>((mnem=="mov_r8_imm"?0xB0:0xB8)+(d&7)));if(mnem=="mov_r8_imm")emit8((uint8_t)v);else if(mnem=="mov_r16_imm"){emit8((uint8_t)v);emit8((uint8_t)(v>>8));}else emit32((int32_t)v);continue;}
            int r=regId(rest.substr(c+1));if(r<0){errorMsg=mnem+": bad reg";return false;}uint8_t rex=static_cast<uint8_t>(0x40|(r>=8?4:0)|(d>=8?1:0));if(rex!=0x40)emit8(rex);
            if(mnem=="movzx32_8"||mnem=="movsx32_8"){emit8(0x0F);emit8(mnem=="movzx32_8"?0xB6:0xBE);}else emit8(mnem=="add_r32"?0x01:mnem=="sub_r32"?0x29:mnem=="and_r32"?0x21:mnem=="or_r32"?0x09:mnem=="xor_r32"?0x31:mnem=="cmp_r32"?0x39:0x85);
            emit8(static_cast<uint8_t>(0xC0|((r&7)<<3)|(d&7)));continue;
        }

        if (mnem=="add_r16" || mnem=="sub_r16" || mnem=="and_r16" || mnem=="or_r16" ||
            mnem=="xor_r16" || mnem=="cmp_r16" || mnem=="test_r16" || mnem=="inc_r16" ||
            mnem=="dec_r16" || mnem=="add_r8" || mnem=="sub_r8" || mnem=="and_r8" ||
            mnem=="or_r8" || mnem=="xor_r8" || mnem=="cmp_r8"){
            size_t c=rest.find(',');int d=regId(c==std::string::npos?rest:rest.substr(0,c));if(d<0){errorMsg=mnem+": bad reg";return false;}
            bool w16=mnem.find("_r16")!=std::string::npos;if(w16)emit8(0x66);
            if(mnem=="inc_r16"||mnem=="dec_r16"){if(d>=8)emit8(0x41);emit8(0xFF);emit8(static_cast<uint8_t>(0xC0|((mnem=="dec_r16"?1:0)<<3)|(d&7)));continue;}
            if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}int r=regId(rest.substr(c+1));if(r<0){errorMsg=mnem+": bad reg";return false;}
            uint8_t rex=static_cast<uint8_t>(0x40|(r>=8?4:0)|(d>=8?1:0));if(rex!=0x40||(!w16&&(d>=4||r>=4)))emit8(rex);
            bool b8=mnem.find("_r8")!=std::string::npos;
            emit8(mnem.rfind("add",0)==0?(b8?0x00:0x01):mnem.rfind("sub",0)==0?(b8?0x28:0x29):mnem.rfind("and",0)==0?(b8?0x20:0x21):mnem.rfind("or",0)==0?(b8?0x08:0x09):mnem.rfind("xor",0)==0?(b8?0x30:0x31):mnem.rfind("cmp",0)==0?(b8?0x38:0x39):0x85);
            emit8(static_cast<uint8_t>(0xC0|((r&7)<<3)|(d&7)));continue;
        }

        if (mnem=="test_r8" || mnem=="inc_r8" || mnem=="dec_r8" || mnem=="movzx64_8" ||
            mnem=="movzx64_16" || mnem=="movsx64_8" || mnem=="movsx64_16" || mnem=="xchg_r8" ||
            mnem=="xchg_r16" || mnem=="xchg_r32" || mnem=="adc_r32" || mnem=="sbb_r32" ||
            mnem=="adc_r16" || mnem=="sbb_r16" || mnem=="adc_r8"){
            size_t c=rest.find(',');int d=regId(c==std::string::npos?rest:rest.substr(0,c));if(d<0){errorMsg=mnem+": bad reg";return false;}
            if(mnem=="inc_r8"||mnem=="dec_r8"){uint8_t rex=static_cast<uint8_t>(0x40|(d>=8?1:0));if(d>=4)emit8(rex);emit8(0xFE);emit8(static_cast<uint8_t>(0xC0|((mnem=="dec_r8"?1:0)<<3)|(d&7)));continue;}
            if(c==std::string::npos){errorMsg=mnem+": missing ','";return false;}int r=regId(rest.substr(c+1));if(r<0){errorMsg=mnem+": bad reg";return false;}
            bool w16=mnem.find("_r16")!=std::string::npos;if(w16)emit8(0x66);bool wide=mnem.find("64")!=std::string::npos;uint8_t rex=static_cast<uint8_t>((wide?0x48:0x40)|(r>=8?1:0)|(d>=8?4:0));if(wide||rex!=0x40||mnem.find("_r8")!=std::string::npos&&(d>=4||r>=4))emit8(rex);
            if(mnem.rfind("movzx",0)==0||mnem.rfind("movsx",0)==0){emit8(0x0F);emit8(mnem.rfind("movzx",0)==0?(mnem.find("_16")!=std::string::npos?0xB7:0xB6):(mnem.find("_16")!=std::string::npos?0xBF:0xBE));}
            else emit8(mnem.rfind("xchg",0)==0?(mnem.find("_r8")!=std::string::npos?0x86:0x87):mnem.rfind("adc",0)==0?(mnem.find("_r8")!=std::string::npos?0x10:0x11):mnem.find("_r8")!=std::string::npos?0x18:0x19);
            emit8(static_cast<uint8_t>(0xC0|((d&7)<<3)|(r&7)));continue;
        }
        if (mnem=="mov") {
            size_t cm=rest.find(','); if(cm==std::string::npos){errorMsg="mov: missing ','";return false;}
            int id=regId(rest.substr(0,cm)); if(id<0){errorMsg="mov: bad reg";return false;}
            emit8(id>=8?0x49:0x48); emit8(0xC7); emit8(0xC0|(id&7));
            emit32((int32_t)atoll(rest.substr(cm+1).c_str())); continue;
        }
        if (mnem=="xor") {
            size_t cm=rest.find(','); if(cm==std::string::npos){errorMsg="xor: missing ','";return false;}
            int a1=regId(rest.substr(0,cm)), b1=regId(rest.substr(cm+1));
            if(a1<0||b1<0){errorMsg="xor: bad reg";return false;}
            const uint8_t rex = static_cast<uint8_t>(0x48 |
                (b1 >= 8 ? 0x04 : 0x00) | (a1 >= 8 ? 0x01 : 0x00));
            emit8(rex); emit8(0x31);
            emit8(static_cast<uint8_t>(0xC0|((a1&7)<<3)|(b1&7))); continue;
        }
        errorMsg="unknown mnemonic: "+mnem; return false;
    }
    // Symbol table: [0]=.text, then labels (sorted by name for determinism).
    std::vector<std::string> symNames{".text"};
    std::map<std::string,uint32_t> symIdx;
    for (auto& kv : labels) { symIdx[kv.first]=symNames.size(); symNames.push_back(kv.first); }
    // Relocations (IMAGE_REL_AMD64_REL32 = 0x0004).
    struct Reloc { uint32_t addr; uint32_t sym; uint16_t type; };
    std::vector<Reloc> relocs;
    for (const Fixup& f : fixups) {
        auto it = labels.find(f.label);
        if (it==labels.end()) { errorMsg="undefined label: "+f.label; return false; }
        relocs.push_back(Reloc{(uint32_t)f.pos, symIdx[f.label], 0x0004});
    }
    // Layout: headers(20+40) + raw + relocs + symtab + strtab.
    const uint32_t hdrSize = 20 + 40;
    const uint32_t rawSize = (uint32_t)code.size();
    const uint32_t relocOff = hdrSize + rawSize;
    const uint32_t relocSize = (uint32_t)(relocs.size() * 10);
    const uint32_t symOff = relocOff + relocSize;
    const uint32_t symCount = (uint32_t)symNames.size();
    const uint32_t symSize = symCount * 18;
    const uint32_t strOff = symOff + symSize;
    std::vector<uint8_t> out;
    auto w16=[&](uint16_t v){ out.push_back((uint8_t)v); out.push_back((uint8_t)(v>>8)); };
    auto w32=[&](uint32_t v){ for(int i=0;i<4;++i) out.push_back((uint8_t)(v>>(8*i))); };
    // File header.
    w16(0x8664); w16(1); w32(0); w32(symOff); w32(symCount); w16(0); w16(0);
    // Section header.
    const char secName[8] = {'.','t','e','x','t',0,0,0};
    for(int i=0;i<8;++i) out.push_back((uint8_t)secName[i]);
    w32(0); w32(0); w32(rawSize); w32(hdrSize); w32(relocOff); w32(0); w16(static_cast<uint16_t>(relocs.size())); w16(0);
    w32(0x60500020);
    // Raw.
    for (uint8_t b : code) out.push_back(b);
    // Relocs.
    for (const Reloc& r : relocs) { w32(r.addr); w32(r.sym); w16(r.type); }
    // Symbol table + COFF string table for names longer than 8 bytes.
    std::vector<uint8_t> strings(4, 0);
    for (const std::string& nm : symNames) {
        if (nm.size() <= 8) {
            for (int i=0;i<8;++i) out.push_back(i<(int)nm.size()?(uint8_t)nm[i]:0);
        } else {
            w32(0); w32(static_cast<uint32_t>(strings.size()));
            strings.insert(strings.end(), nm.begin(), nm.end()); strings.push_back(0);
        }
        const uint32_t value = (nm==".text") ? 0u : static_cast<uint32_t>(labels.at(nm));
        w32(value); w16(1); w16(0);
        out.push_back((nm==".text") ? 3 : 2); out.push_back(0);
    }
    const uint32_t stringSize=static_cast<uint32_t>(strings.size());
    strings[0]=(uint8_t)stringSize; strings[1]=(uint8_t)(stringSize>>8); strings[2]=(uint8_t)(stringSize>>16); strings[3]=(uint8_t)(stringSize>>24);
    out.insert(out.end(), strings.begin(), strings.end());
    // Write.
    std::string narrow(outputObjPath.begin(), outputObjPath.end());
    FILE* fp = std::fopen(narrow.c_str(), "wb");
    if (!fp) { errorMsg="cannot open output"; return false; }
    bool ok = std::fwrite(out.data(),1,out.size(),fp)==out.size();
    if (std::fclose(fp)!=0) ok=false;
    if (!ok) errorMsg="write failed";
    return ok;
}

// ---- AssembleAndLink: real minimal PE64 emitter (Batch 213) ---------------
bool AssembleAndLink(const std::string& source, const std::wstring& outputExePath,
                     std::string& errorMsg) {
    AssemblyResult ar;
    if (!AssembleToBuffer(source, ar, errorMsg)) return false;
    const std::vector<uint8_t>& code = ar.code;
    const uint32_t textRva = 0x1000;
    const uint32_t rawPtr = 0x400;
    const uint32_t optSize = 240;  // PE32+
    const uint32_t numSec = 1;
    const uint32_t hdrBytes = 0x80 + 4 + 20 + optSize + numSec * 40;
    const uint32_t hdrSize = (hdrBytes + 0x1FFu) & ~0x1FFu;
    uint32_t rawSize = (uint32_t)code.size();
    rawSize = (rawSize + 0x1FF) & ~0x1FFu;
    uint32_t imageSize = (textRva + rawSize + 0xFFF) & ~0xFFFu;
    std::vector<uint8_t> out;
    auto w8=[&](uint8_t v){ out.push_back(v); };
    auto w16=[&](uint16_t v){ out.push_back((uint8_t)v); out.push_back((uint8_t)(v>>8)); };
    auto w32=[&](uint32_t v){ for(int i=0;i<4;++i) out.push_back((uint8_t)(v>>(8*i))); };
    auto w64=[&](uint64_t v){ for(int i=0;i<8;++i) out.push_back((uint8_t)(v>>(8*i))); };
    out.push_back('M'); out.push_back('Z');
    for (int i=0;i<0x3A;++i) w8(0);
    w32(0x80);
    for (int i=0;i<0x40;++i) w8(0);
    out.push_back('P'); out.push_back('E'); w16(0);
    w16(0x8664); w16(numSec); w32(0); w32(0); w32(0); w16(optSize); w16(0x0022);
    w16(0x20B); w8(0); w8(0);
    w32(rawSize); w32(0); w32(0); w32(textRva); w32(textRva);
    w64(0x140000000ull); w32(0x1000); w32(0x200);
    w16(6); w16(0); w32(0); w32(rawSize); w32(0);
    w32(imageSize); w32(hdrSize); w32(0); w16(3); w16(0);
    w64(0); w32(0); w32(0); w32(0); w32(0); w32(0);
    for (int i=0;i<16;++i) { w32(0); w32(0); }
    const char sn[8]={'.','t','e','x','t',0,0,0};
    for(int i=0;i<8;++i) w8((uint8_t)sn[i]);
    w32(rawSize); w32(textRva); w32(rawSize); w32(rawPtr); w32(0); w32(0); w16(0); w16(0); w32(0x60500020);
    while (out.size() < rawPtr) w8(0);
    for (uint8_t b : code) w8(b);
    while (out.size() < rawPtr + rawSize) w8(0);
    std::string narrow(outputExePath.begin(), outputExePath.end());
    FILE* fp = std::fopen(narrow.c_str(), "wb");
    if (!fp) { errorMsg="cannot open output"; return false; }
    bool ok = std::fwrite(out.data(),1,out.size(),fp)==out.size();
    if (std::fclose(fp)!=0) ok=false;
    if (!ok) errorMsg="write failed";
    return ok;
}

// ---- C exports (Tool Registry) --------------------------------------------
extern "C" __declspec(dllexport) int AssembleSovereign(const char* source, const wchar_t* outputPath,
                                                       char* errorBuf, size_t errorBufSize) {
    std::string err;
    bool ok = AssembleAndLink(source ? source : "", outputPath ? outputPath : L"", err);
    if (!ok && errorBuf && errorBufSize) std::snprintf(errorBuf, errorBufSize, "%s", err.c_str());
    return ok ? 0 : 1;
}

extern "C" __declspec(dllexport) int AssembleSovereignCOFF(const char* source, const wchar_t* outputObjPath,
                                                           char* errorBuf, size_t errorBufSize) {
    std::string err;
    bool ok = AssembleToCOFF(source ? source : "", outputObjPath ? outputObjPath : L"", err);
    if (!ok && errorBuf && errorBufSize) std::snprintf(errorBuf, errorBufSize, "%s", err.c_str());
    return ok ? 0 : 1;
}

} // namespace SovereignAssembler