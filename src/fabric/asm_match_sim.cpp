// Read-only verifier: parse each _try_<Label> comparison block in
// fabric_physical.asm, extract its (offset, kind, immediate) checks, decode
// the intended name from the label, and compare the name's REAL ASCII bytes
// against the assembly-implied bytes. Reports exactly which bytes are wrong.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

static std::string readFile(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) { printf("CANNOT READ %s\n", path); return ""; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    std::string s; s.resize(n);
    if (n > 0) fread(&s[0], 1, n, f);
    fclose(f);
    return s;
}

struct Check { int off; int kind; uint32_t imm; };
struct Block { std::string label; std::vector<Check> checks; };

static uint32_t toDword(const char* n) {
    uint32_t d = (uint8_t)n[0] | ((uint32_t)(uint8_t)n[1] << 8)
               | ((uint32_t)(uint8_t)n[2] << 16) | ((uint32_t)(uint8_t)n[3] << 24);
    return d;
}
static uint16_t toWord(const char* n) {
    return (uint16_t)((uint8_t)n[0] | ((uint16_t)(uint8_t)n[1] << 8));
}

int main() {
    std::string src = readFile("fabric_physical.asm");
    if (src.empty()) return 1;

    std::vector<Block> blocks;
    std::string cur;
    size_t p = 0;
    while (p < src.size()) {
        size_t nl = src.find('\n', p);
        std::string line = (nl == std::string::npos) ? src.substr(p) : src.substr(p, nl - p);
        p = (nl == std::string::npos) ? src.size() : nl + 1;

        size_t lbl = line.find("_try_");
        if (lbl != std::string::npos) {
            size_t end = line.find(':', lbl);
            size_t nl2 = line.find('\n', lbl);
            if (nl2 < end) end = nl2;
            cur = line.substr(lbl + 5, end - lbl - 5);
            blocks.push_back({cur, {}});
            continue;
        }
        if (cur.empty()) continue;
        size_t c = line.find("cmp ");
        if (c == std::string::npos) continue;
        int kind = line.find("dword ptr") != std::string::npos ? 1 :
                   line.find("word ptr") != std::string::npos ? 2 : 0;
        if (kind == 0) continue;
        size_t br = line.find("[rax");
        if (br == std::string::npos) continue;
        size_t plus = line.find('+', br);
        if (plus == std::string::npos) continue;
        size_t comma = line.find(',', plus);
        if (comma == std::string::npos) continue;
        size_t sp = line.find(' ', comma + 1);
        if (sp == std::string::npos) sp = line.size();
        std::string immHex = line.substr(comma + 1, sp - comma - 1);
        if (!immHex.size()) continue;
        int off = std::stoi(immHex, nullptr, 16);
        uint32_t imm = (uint32_t)strtoul(immHex.c_str(), nullptr, 16);
        blocks.back().checks.push_back({off, kind, imm});
    }

    printf("Parsed %d _try_ blocks.\n\n", (int)blocks.size());

    for (auto& b : blocks) {
        printf("=== %s (checks: %zu) ===\n", b.label.c_str(), b.checks.size());
        bool allGood = true;
        for (auto& ck : b.checks) {
            // For the intended name, what bytes SHOULD be at this offset?
            // We don't know name length a priori; decode the immediate's implied
            // bytes and compare to the name's actual bytes at that offset.
            const char* nm = b.label.c_str();
            size_t len = strlen(nm);
            bool fit = (ck.kind == 1) ? (ck.off + 4 <= len) : (ck.off + 2 <= len);
            std::string dec(4, ' ');
            dec[0] = (char)(ck.imm & 0xff);
            dec[1] = (char)((ck.imm >> 8) & 0xff);
            dec[2] = (char)((ck.imm >> 16) & 0xff);
            dec[3] = (char)((ck.imm >> 24) & 0xff);
            printf("    off=%3d %-5s imm=0x%08X implied='%c%c%c%c'",
                   ck.off, ck.kind == 1 ? "dword" : "word", ck.imm, dec[0], dec[1], dec[2], dec[3]);
            if (!fit) {
                printf("  [BEYOND NAME LEN %zu]\n", len);
                continue;
            }
            // Actual bytes of the name at this offset:
            char actual[4];
            if (ck.kind == 1) {
                uint32_t am = toDword(nm + ck.off);
                char ambuf[5] = {nm[ck.off], nm[ck.off+1], nm[ck.off+2], nm[ck.off+3], 0};
                printf(" actual=0x%08X '%s'", am, ambuf);
                if (am != ck.imm) { printf("   <<< MISMATCH"); allGood = false; }
            } else {
                uint16_t am = toWord(nm + ck.off);
                char ambuf[3] = {nm[ck.off], nm[ck.off+1], 0};
                printf(" actual=0x%04X '%s'", am, ambuf);
                if ((uint16_t)am != ck.imm) { printf("   <<< MISMATCH"); allGood = false; }
            }
            printf("\n");
        }
        printf("  RESULT: %s\n\n", allGood ? "ALL BYTES OK" : "BYTE MISMATCH (would fail resolution)");
    }
    return 0;
}
