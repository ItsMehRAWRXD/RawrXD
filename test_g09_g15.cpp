// cl /O2 /EHsc /std:c++20 test_g09_g15.cpp /link psapi.lib
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>
#include <thread>
#include <atomic>
#include <chrono>

using GenesisFn = uint64_t(__fastcall*)(const char*, uint64_t, char*, uint64_t);

enum Op : uint8_t {
    OP_NOP       = 0x00,
    OP_CONST     = 0x01,
    OP_ADD       = 0x02,
    OP_SUB       = 0x03,
    OP_MUL       = 0x04,
    OP_DIV       = 0x05,
    OP_ASSERT_GT = 0x06,
    OP_JMP       = 0x07,
    OP_JGT       = 0x08,
    OP_EMIT      = 0x09
};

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

    // -------------------------------------------------------------------------
    // G09: Multi-node dependency graph: ((14 + 28) * 3) - 26 = 100
    // -------------------------------------------------------------------------
    auto g09 = BuildGraph(0, {
        {OP_CONST, 0, 0, 0, 0, 14},
        {OP_CONST, 1, 0, 0, 0, 32},
        {OP_ADD,   2, 0, 1, 0, 0},   // r2 = r0 + r1 = 42
        {OP_CONST, 3, 0, 0, 0, 3},
        {OP_MUL,   4, 2, 3, 0, 0},   // r4 = r2 * r3 = 126
        {OP_CONST, 5, 0, 0, 0, 26},
        {OP_SUB,   6, 4, 5, 0, 0},   // r6 = r4 - r5 = 100
        {OP_EMIT,  0, 6, 0, 0, 0}
    });
    if (RunCase(GenesisCompileAndRun, g09, out) && out == "100") {
        std::printf("[PASS] G09: Multi-node dependency graph -> '%s'\n", out.c_str());
    } else {
        std::printf("[FAIL] G09: Expected '100', got '%s'\n", out.c_str());
        failures++;
    }

    // -------------------------------------------------------------------------
    // G10: Conditional branching & state transitions (if 50 > 20 -> emit 777)
    // -------------------------------------------------------------------------
    auto g10 = BuildGraph(0, {
        {OP_CONST, 0, 0, 0, 0, 50},
        {OP_CONST, 1, 0, 0, 0, 20},
        {OP_JGT,   0, 0, 1, 5, 0},   // if r0 > r1 jump to node 5
        {OP_CONST, 2, 0, 0, 0, 111}, // untaken branch
        {OP_EMIT,  0, 2, 0, 0, 0},
        {OP_CONST, 2, 0, 0, 0, 777}, // taken branch
        {OP_EMIT,  0, 2, 0, 0, 0}
    });
    if (RunCase(GenesisCompileAndRun, g10, out) && out == "777") {
        std::printf("[PASS] G10: Conditional branching -> '%s'\n", out.c_str());
    } else {
        std::printf("[FAIL] G10: Expected '777', got '%s'\n", out.c_str());
        failures++;
    }

    // -------------------------------------------------------------------------
    // G11: Cycle detection & bounded execution (node 0 -> node 1 -> node 0)
    // -------------------------------------------------------------------------
    auto g11 = BuildGraph(0, {
        {OP_JMP,  0, 0, 0, 1, 0},
        {OP_JMP,  0, 0, 0, 0, 0},
        {OP_EMIT, 0, 0, 0, 0, 0}
    });
    if (!RunCase(GenesisCompileAndRun, g11, out) && out.empty()) {
        std::printf("[PASS] G11: Cycle detection & bounded execution (suppressed)\n");
    } else {
        std::printf("[FAIL] G11: Cycle was not trapped\n");
        failures++;
    }

    // -------------------------------------------------------------------------
    // G12: Malformed input & buffer boundary testing
    // -------------------------------------------------------------------------
    char tiny_buf[1] = {'X'};
    std::vector<char> truncated(g09.begin(), g09.begin() + 10);
    bool g12_ok = true;
    g12_ok &= (GenesisCompileAndRun(nullptr, 16, tiny_buf, 1) == 0);
    g12_ok &= (GenesisCompileAndRun(g09.data(), g09.size(), nullptr, 64) == 0);
    g12_ok &= (GenesisCompileAndRun(g09.data(), g09.size(), tiny_buf, 1) == 0);
    g12_ok &= (GenesisCompileAndRun(truncated.data(), truncated.size(), tiny_buf, 1) == 0);
    g12_ok &= (GenesisCompileAndRun("BADMAGIC1234", 12, tiny_buf, 1) == 0);
    if (g12_ok) {
        std::printf("[PASS] G12: Malformed input & buffer boundary guards\n");
    } else {
        std::printf("[FAIL] G12: Boundary guard failed\n");
        failures++;
    }

    // -------------------------------------------------------------------------
    // G13: Concurrent execution & thread safety (8 threads x 2,500 calls)
    // -------------------------------------------------------------------------
    std::atomic<int> thread_errors{0};
    std::vector<std::thread> workers;
    for (int t = 0; t < 8; ++t) {
        workers.emplace_back([&, t]() {
            const auto& payload = (t % 2 == 0) ? g09 : g10;
            const char* expected = (t % 2 == 0) ? "100" : "777";
            char local_buf[64];
            for (int i = 0; i < 2500; ++i) {
                uint64_t n = GenesisCompileAndRun(payload.data(), payload.size(), local_buf, sizeof(local_buf));
                if (n != 3 || std::memcmp(local_buf, expected, 3) != 0) {
                    thread_errors.fetch_add(1, std::memory_order_relaxed);
                    break;
                }
            }
        });
    }
    for (auto& w : workers) w.join();
    if (thread_errors.load() == 0) {
        std::printf("[PASS] G13: Concurrent execution (8 threads, 20,000 calls, 0 races)\n");
    } else {
        std::printf("[FAIL] G13: %d thread errors detected\n", thread_errors.load());
        failures++;
    }

    // -------------------------------------------------------------------------
    // G14 & G15: Sustained 100,000 invocations + Memory/Handle leak verification
    // -------------------------------------------------------------------------
    PROCESS_MEMORY_COUNTERS_EX pmc_before{}, pmc_after{};
    DWORD handles_before = 0, handles_after = 0;
    GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc_before), sizeof(pmc_before));
    GetProcessHandleCount(GetCurrentProcess(), &handles_before);

    auto t0 = std::chrono::steady_clock::now();
    bool g14_ok = true;
    char loop_buf[64];
    for (int i = 0; i < 100000; ++i) {
        uint64_t n = GenesisCompileAndRun(g09.data(), g09.size(), loop_buf, sizeof(loop_buf));
        if (n != 3 || std::memcmp(loop_buf, "100", 3) != 0) {
            g14_ok = false;
            break;
        }
    }
    auto t1 = std::chrono::steady_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc_after), sizeof(pmc_after));
    GetProcessHandleCount(GetCurrentProcess(), &handles_after);

    if (g14_ok) {
        std::printf("[PASS] G14: Sustained 100,000 invocations in %.2f ms\n", ms);
    } else {
        std::printf("[FAIL] G14: Sustained execution parity failure\n");
        failures++;
    }

    int64_t mem_delta = static_cast<int64_t>(pmc_after.PrivateUsage) - static_cast<int64_t>(pmc_before.PrivateUsage);
    int64_t handle_delta = static_cast<int64_t>(handles_after) - static_cast<int64_t>(handles_before);
    if (mem_delta <= 4096 && handle_delta == 0) {
        std::printf("[PASS] G15: Zero memory/handle leaks (PrivateDelta=%lld B, HandleDelta=%lld)\n", mem_delta, handle_delta);
    } else {
        std::printf("[FAIL] G15: Resource delta exceeded threshold (PrivateDelta=%lld B, HandleDelta=%lld)\n", mem_delta, handle_delta);
        failures++;
    }

    FreeLibrary(dll);
    std::printf("\n=== G09-G15 Certification: %s (failures=%d) ===\n", failures == 0 ? "ALL PASS" : "FAILED", failures);
    return failures == 0 ? 0 : 1;
}