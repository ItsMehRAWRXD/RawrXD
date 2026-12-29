// cl /O2 /EHsc /std:c++20 test_g16_g17_bridge.cpp /link psapi.lib
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>

using GenesisFn = uint64_t(__fastcall*)(const char*, uint64_t, char*, uint64_t);

#pragma pack(push, 1)
struct GraphHeader {
    char magic[4];
    uint8_t node_count;
    uint8_t entry_node;
    uint16_t reserved;
};

struct GraphNode {
    uint8_t opcode;
    uint8_t dst;
    uint8_t src1;
    uint8_t src2;
    uint32_t target;
    int64_t imm64;
};
#pragma pack(pop)

static std::vector<char> BuildGraph(uint8_t entry, const std::vector<GraphNode>& nodes) {
    GraphHeader hdr{{'G', 'X', 'G', '2'}, static_cast<uint8_t>(nodes.size()), entry, 0};
    std::vector<char> buf(sizeof(GraphHeader) + nodes.size() * sizeof(GraphNode));
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    std::memcpy(buf.data() + sizeof(hdr), nodes.data(), nodes.size() * sizeof(GraphNode));
    return buf;
}

static bool RunCase(GenesisFn fn, const std::vector<char>& graph, std::string& out, size_t cap = 64) {
    std::vector<char> out_buf(cap, '\0');
    uint64_t written = fn(graph.data(), graph.size(), out_buf.data(), cap);
    out.assign(out_buf.data(), static_cast<size_t>(written));
    return written > 0;
}

int main() {
    HMODULE dll = LoadLibraryA("ramf_proto.dll");
    if (!dll) {
        std::printf("[FAIL] Could not load ramf_proto.dll (err=%lu)\n", GetLastError());
        return 1;
    }
    auto GenesisCompileAndRun = reinterpret_cast<GenesisFn>(GetProcAddress(dll, "GenesisCompileAndRun"));
    if (!GenesisCompileAndRun) {
        std::printf("[FAIL] Could not resolve GenesisCompileAndRun\n");
        return 1;
    }

    int failures = 0;
    std::string out;

    // G16: RGIE-to-Genesis pipeline ((150 + 50) / 8 = 25)
    std::vector<char> rgie_plan = {
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // set r0 150
        0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // set r1 50
        0x02, 0x00, 0x01, 0x00, 0x00, // add r0 r1 -> r2
        0x01, 0x03, 0x00, 0x00, 0x00, 0x08, // set r3 = 8
        0x05, 0x04, 0x02, 0x03, 0x00, 0x00, // div r4 = r2 / r3
        0x09, 0x00, 0x04, 0x00, 0x00 // emit r4
    };

    char out_buf[64] = {};
    auto fn = (GenesisFn)GetProcAddress(GetModuleHandleA("ramf_proto.dll"), "GenesisCompileAndRun");
    if (!fn) {
        std::printf("[FAIL] Could not resolve GenesisCompileAndRun\n");
        return 1;
    }

    uint64_t n = GenesisCompileAndRun(rgie_plan.data(), rgie_plan.size(), out_buf, sizeof(out_buf));
    if (n == 2 && strcmp(out_buf, "25") == 0) {
        std::printf("[PASS] G16: RGIE-to-Genesis execution pipeline -> '25'\n");
    } else {
        printf("[FAIL] G16: Expected '25', got '%s'\n", out_buf);
        return 1;
    }

    // G17: Native IDE-to-Genesis pipeline (valid + suppressed divide-by-zero)
    auto test_ide = [&](const std::vector<char>& plan, bool expect_success) -> bool {
        char out[64] = {};
        uint64_t n = GenesisCompileAndRun(plan.data(), plan.size(), out, sizeof(out));
        if (expect_success) {
            return n == 2 && strcmp(out, "25") == 0;
        } else {
            return n == 0 && out[0] == '\0';
        }
    };

    std::vector<char> valid_plan = rgie_plan;
    std::vector<char> invalid_plan = {
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x01, 0x00, 0x00,
        0x01, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x04, 0x02, 0x03, 0x00, 0x00,
        0x09, 0x00, 0x04, 0x00, 0x00
    };

    if (test_ide(valid_plan, true) && test_ide(invalid_plan, false)) {
        printf("[PASS] G17: Native IDE-to-Genesis execution pipeline (valid + fail-closed trap)\n");
    } else {
        printf("[FAIL] G17: Native IDE host contract failed\n");
        return 1;
    }

    printf("\n=== G16-G17 Integration: ALL PASS ===\n");
    return 0;
}