#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <algorithm>
#include <cstring>
#include <vector>

extern "C" {
int FabricShardTableInit();
int64_t FabricShardTableOpen(const wchar_t* path);
int FabricShardTableGetSize(int64_t slot, uint64_t* size_out);
int FabricShardTableReadAt(int64_t slot, uint64_t offset, void* dest,
                           uint32_t length, uint64_t* bytes_read);
int FabricShardTableClose(int64_t slot);
int FabricShardTableShutdown();
int FabricShardTableDumpSlot(int64_t slot, void* out_buf);
extern unsigned long long g_shard_table_base;
extern unsigned long long g_shard_table_count;
extern unsigned long long g_fabric_open_stage_f1d4;
extern unsigned long long g_fabric_last_bytes_read;
extern unsigned long long g_fabric_last_ctx;
extern unsigned long long g_fabric_last_rax;
}

static bool check(bool value, const char* name) {
    std::printf("%s: %s\n", name, value ? "PASS" : "FAIL");
    return value;
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("F1_D0_START\n");
    constexpr uint32_t size = 12345;
    const wchar_t* path = L"F:\\rawrxd\\fabric_f1_12345.bin";
    std::vector<unsigned char> expected(size);
    for (uint32_t i = 0; i < size; ++i)
        expected[i] = static_cast<unsigned char>((i * 37u + 11u) & 0xffu);

    FILE* file = nullptr;
    std::printf("F1_D0_CREATE_SHARD\n");
    if (_wfopen_s(&file, path, L"wb") != 0 || file == nullptr)
        return 2;
    const bool wrote = std::fwrite(expected.data(), 1, expected.size(), file) == expected.size();
    std::fclose(file);
    if (!check(wrote, "CREATE_12345")) return 2;

    std::printf("F1_D0_FABRIC_INIT\n");
    bool ok = FabricShardTableInit() == 1;
    std::printf("F1_D0_FABRIC_OPEN\n");
    unsigned char slot0[64] = {};
    FabricShardTableDumpSlot(0, slot0);
    uint64_t slot0_state = 0;
    std::memcpy(&slot0_state, slot0 + 24, sizeof(slot0_state));
    std::printf("SLOT0_BEFORE state=%llu\n", static_cast<unsigned long long>(slot0_state));
    HANDLE direct = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    std::printf("DIRECT_CREATE handle=%p error=%lu\n", direct,
                static_cast<unsigned long>(GetLastError()));
    LARGE_INTEGER direct_size{};
    BOOL direct_size_ok = direct != INVALID_HANDLE_VALUE && GetFileSizeEx(direct, &direct_size);
    std::printf("DIRECT_SIZE ok=%d size=%lld error=%lu\n", direct_size_ok ? 1 : 0,
                direct_size.QuadPart, static_cast<unsigned long>(GetLastError()));
    if (direct != INVALID_HANDLE_VALUE) CloseHandle(direct);
    int64_t slot = ok ? FabricShardTableOpen(path) : -1;
    const DWORD open_error = GetLastError();
    const DWORD attrs = GetFileAttributesW(path);
    std::printf("FABRIC_OPEN_DIAGNOSTIC path_valid=%d table_base=%016llx table_count=%llu slot=%lld create_error=%lu attrs=%lu\n",
                attrs != INVALID_FILE_ATTRIBUTES,
                static_cast<unsigned long long>(g_shard_table_base),
                static_cast<unsigned long long>(g_shard_table_count),
                static_cast<long long>(slot),
                static_cast<unsigned long>(open_error),
                static_cast<unsigned long>(attrs));
    std::printf("OPEN_STAGE=%llu\n", static_cast<unsigned long long>(g_fabric_open_stage_f1d4));
    ok = check(ok && slot >= 0 && slot < 64, "OPEN") && ok;
    if (!ok) {
        FabricShardTableShutdown();
        DeleteFileW(path);
        return 1;
    }

    uint64_t published = 0;
    std::printf("F1_D0_SIZE_QUERY\n");
    ok = check(FabricShardTableGetSize(slot, &published) == 1 && published == size,
               "SIZE_12345") && ok;

    unsigned char first = 0;
    uint64_t got = 0;
    std::printf("F1_D0_READ_FIRST\n");
    unsigned char slot_dump[64] = {};
    int dump_rc = FabricShardTableDumpSlot(slot, slot_dump);
    uint64_t slot_handle = 0, slot_size = 0, slot_gen = 0, slot_state = 0;
    std::memcpy(&slot_handle, slot_dump + 0, sizeof(slot_handle));
    std::memcpy(&slot_size, slot_dump + 8, sizeof(slot_size));
    std::memcpy(&slot_gen, slot_dump + 16, sizeof(slot_gen));
    std::memcpy(&slot_state, slot_dump + 24, sizeof(slot_state));
    std::printf("  DUMP slot=%lld handle=%llx size=%llu gen=%llu state=%llu\n",
                static_cast<long long>(slot),
                static_cast<unsigned long long>(slot_handle),
                static_cast<unsigned long long>(slot_size),
                static_cast<unsigned long long>(slot_gen),
                static_cast<unsigned long long>(slot_state));
    ok = check(FabricShardTableReadAt(slot, 0, &first, 1, &got) == 1 &&
               got == 1 && first == expected[0], "READ_FIRST") && ok;
    std::printf("  READ_FIRST: rc=1? got=%llu first=%u expected=%u "
                "fabric_last_ctx=%llx fabric_last_rax=%llu fabric_last_bytes_read=%llu\n",
                static_cast<unsigned long long>(got), static_cast<unsigned int>(first),
                static_cast<unsigned int>(expected[0]),
                static_cast<unsigned long long>(g_fabric_last_ctx),
                static_cast<unsigned long long>(g_fabric_last_rax),
                static_cast<unsigned long long>(g_fabric_last_bytes_read));

    unsigned char last = 0;
    got = 0;
    std::printf("F1_D0_READ_LAST\n");
    dump_rc = FabricShardTableDumpSlot(slot, slot_dump);
    std::memcpy(&slot_handle, slot_dump + 0, sizeof(slot_handle));
    std::memcpy(&slot_size, slot_dump + 8, sizeof(slot_size));
    std::memcpy(&slot_gen, slot_dump + 16, sizeof(slot_gen));
    std::memcpy(&slot_state, slot_dump + 24, sizeof(slot_state));
    std::printf("  DUMP slot=%lld handle=%llx size=%llu gen=%llu state=%llu\n",
                static_cast<long long>(slot),
                static_cast<unsigned long long>(slot_handle),
                static_cast<unsigned long long>(slot_size),
                static_cast<unsigned long long>(slot_gen),
                static_cast<unsigned long long>(slot_state));
    ok = check(FabricShardTableReadAt(slot, size - 1, &last, 1, &got) == 1 &&
               got == 1 && last == expected[size - 1], "READ_LAST") && ok;
    std::printf("  READ_LAST: rc=1? got=%llu last=%u expected=%u "
                "fabric_last_ctx=%llx fabric_last_rax=%llu fabric_last_bytes_read=%llu\n",
                static_cast<unsigned long long>(got), static_cast<unsigned int>(last),
                static_cast<unsigned int>(expected[size - 1]),
                static_cast<unsigned long long>(g_fabric_last_ctx),
                static_cast<unsigned long long>(g_fabric_last_rax),
                static_cast<unsigned long long>(g_fabric_last_bytes_read));

    constexpr uint64_t boundary = 4096;
    std::vector<unsigned char> chunk(64);
    got = 0;
    std::printf("F1_D0_READ_BOUNDARY\n");
    dump_rc = FabricShardTableDumpSlot(slot, slot_dump);
    std::memcpy(&slot_handle, slot_dump + 0, sizeof(slot_handle));
    std::memcpy(&slot_size, slot_dump + 8, sizeof(slot_size));
    std::memcpy(&slot_gen, slot_dump + 16, sizeof(slot_gen));
    std::memcpy(&slot_state, slot_dump + 24, sizeof(slot_state));
    std::printf("  DUMP slot=%lld handle=%llx size=%llu gen=%llu state=%llu\n",
                static_cast<long long>(slot),
                static_cast<unsigned long long>(slot_handle),
                static_cast<unsigned long long>(slot_size),
                static_cast<unsigned long long>(slot_gen),
                static_cast<unsigned long long>(slot_state));
    ok = check(FabricShardTableReadAt(slot, boundary - 16, chunk.data(),
                                      static_cast<uint32_t>(chunk.size()), &got) == 1 &&
               got == chunk.size() &&
               std::equal(chunk.begin(), chunk.end(), expected.begin() + boundary - 16),
               "READ_BOUNDARY") && ok;
    std::printf("  READ_BOUNDARY: rc=1? got=%llu expected=%llu "
                "fabric_last_ctx=%llx fabric_last_rax=%llu fabric_last_bytes_read=%llu\n",
                static_cast<unsigned long long>(got), static_cast<unsigned long long>(chunk.size()),
                static_cast<unsigned long long>(g_fabric_last_ctx),
                static_cast<unsigned long long>(g_fabric_last_rax),
                static_cast<unsigned long long>(g_fabric_last_bytes_read));

    unsigned char rejected = 0;
    got = 99;
    ok = check(FabricShardTableReadAt(slot, size, &rejected, 1, &got) == 0 && got == 0,
               "REJECT_EOF") && ok;

    std::printf("F1_D0_CLOSE\n");
    ok = check(FabricShardTableClose(slot) == 1, "CLOSE") && ok;
    uint64_t after_close = 0;
    ok = check(FabricShardTableGetSize(slot, &after_close) == 0, "CLOSED_SLOT") && ok;
    ok = check(FabricShardTableShutdown() == 1, "SHUTDOWN") && ok;
    DeleteFileW(path);
    std::printf("F1_D0_EXIT\n");
    std::printf("FABRIC_F1_LIFECYCLE: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
