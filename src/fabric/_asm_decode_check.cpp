// Read-only static decoder. Parses the cmp constants from fabric_physical.asm
// and decodes the ASCII string each export-check compares against, then prints
// the verdict against the REAL kernel32 export names (ASCII). No execution of
// the module, no assumption. Pure string decoding of the assembly constants.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

// Read a file fully.
static std::string readFile(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) { printf("CANNOT READ %s\n", path); return ""; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    std::string s; s.resize(n);
    if (n > 0) fread(&s[0], 1, n, f);
    fclose(f);
    return s;
}

// Decode a hex dword/word immediate as little-endian bytes -> ASCII.
// The asm compares the memory dword (LE bytes in file order) to an immediate.
// So the memory bytes = bytes of the immediate in LE order.
static std::string decodeDword(uint32_t imm) {
    char b[4] = {(char)(imm & 0xff), (char)((imm >> 8) & 0xff),
                 (char)((imm >> 16) & 0xff), (char)((imm >> 24) & 0xff)};
    std::string s(b, 4); return s;
}
static std::string decodeWord(uint16_t imm) {
    char b[2] = {(char)(imm & 0xff), (char)((imm >> 8) & 0xff)};
    std::string s(b, 2); return s;
}

struct Check { int offset; std::string expected_ascii; };

// The export name check sequence: (offset, immediate, hex, isWord)
// We parse from source lines like:
//   cmp dword ptr [rax+8], 0057h          ; comment
//   cmp word ptr [rax+0Ch], 0057h
static bool parseHex(const std::string& hex, uint32_t& out) {
    if (hex.size() > 8) return false;
    out = (uint32_t)strtoul(hex.c_str(), nullptr, 16); return true;
}

int main() {
    std::string src = readFile("fabric_physical.asm");
    if (src.empty()) return 1;

    std::vector<std::pair<std::string, std::vector<Check>>> names;
    std::string cur;

    // We iterate lines and collect cmp dword/word patterns for [rax+off].
    size_t p = 0;
    auto getLine = [&]() -> std::string {
        size_t nl = src.find('\n', p);
        if (nl == std::string::npos) { std::string l = src.substr(p); p = src.size(); return l; }
        std::string l = src.substr(p, nl - p); p = nl + 1; return l;
    };
    while (p < src.size()) {
        std::string line = getLine();
        // match "cmp (dword|word) ptr [rax+0Xh], HEXh"
        size_t cmp = line.find("cmp ");
        if (cmp == std::string::npos) continue;
        bool isDword = line.find("dword ptr") != std::string::npos;
        bool isWord  = line.find("word ptr") != std::string::npos;
        if (!isDword && !isWord) continue;
        size_t bracket = line.find("[rax");
        if (bracket == std::string::npos) continue;
        size_t plus = line.find('+', bracket);
        if (plus == std::string::npos) continue;
        size_t end = line.find(',', plus);
        if (end == std::string::npos) continue;
        std::string off = line.substr(plus + 1, end - plus - 1);
        // parse offset hex
        int offv;
        try { offv = std::stoi(off, nullptr, 16); } catch (...) { continue; }
        size_t comma = line.find(',', end);
        if (comma == std::string::npos) continue;
        size_t sp = line.find(' ', comma + 1);
        if (sp == std::string::npos) sp = line.size();
        std::string immHex = line.substr(comma + 1, sp - comma - 1);
        uint32_t imm = 0;
        if (!parseHex(immHex, imm)) continue;

        // New base name when we hit offset 0 dword compare.
        if (offv == 0 && isDword) {
            cur = decodeDword(imm);
            names.clear();
            names.emplace_back(cur, std::vector<Check>());
            // this offset-0 check
            names.back().second.push_back({0, decodeDword(imm)});
            continue;
        }
        if (names.empty()) continue;
        std::string decoded = isDword ? decodeDword(imm) : decodeWord((uint16_t)imm);
        names.back().second.push_back({offv, decoded});
    }

    // Real kernel32 export names (ANSI, ASCII).
    const char* realExports[] = {
        "CreateFileW", "ReadFile", "WriteFile", "SetFilePointerEx",
        "GetFileSizeEx", "CloseHandle", "VirtualAlloc", "VirtualFree",
        "GetSystemInfo", "ExitProcess", "ExitThread", "TerminateProcess",
        "GetSystemTimeAsFileTime", "QueryPerformanceCounter",
        "LocalAlloc", "LocalFree", "HeapAlloc", "HeapFree", nullptr
    };

    printf("=== Decoded export-name checks from assembly (base names) ===\n");
    for (auto& name : names) {
        printf("%-18s -> base=%s (len=%zu)\n",
               name.first.c_str(),
               name.second.empty() ? "?" : name.second[0].expected_ascii.c_str(),
               name.second.size());
    }

    printf("\n=== Verdict: which real export does the offset-0..8 sequence match? ===\n");
    for (auto& chk : names) {
        // Build the expected full byte sequence from the recorded offsets.
        // Only reliable if we have offset 0 and a few consecutive offsets.
        // Reconstruct ASCII from lowest..highest offsets.
        int maxOff = 0;
        for (auto& c : chk.second) maxOff = std::max(maxOff, c.offset + (int)c.expected_ascii.size());
        std::string got; got.resize(maxOff, '?');
        for (auto& c : chk.second) {
            for (size_t i = 0; i < c.expected_ascii.size(); ++i)
                got[c.offset + i] = c.expected_ascii[i];
        }
        printf("asm-decoded[%s] = %s\n", chk.second.empty() ? "?":chk.second[0].expected_ascii.c_str(), got.c_str());
        for (const char* e : realExports) {
            if (strncmp(e, got.c_str(), std::min(strlen(e), got.size())) == 0 &&
                strlen(e) >= (size_t)chk.second.front().offset + 4) {
                printf("   MATCH %s\n", e);
            }
        }
    }
    return 0;
}
