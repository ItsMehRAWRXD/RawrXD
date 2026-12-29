#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

struct alignas(16) RGIE_LAYER_WINDOW {
    uint64_t MappedBasePtr;
    uint64_t UserSlicePtr;
    uint64_t AlignedOffset;
    uint64_t AlignedLength;
    uint64_t RequestedOffset;
    uint64_t RequestedLength;
};

extern "C" uint32_t RGIEVerifyProcessIntegrity(void* pTargetCodeAddr);
extern "C" void RGIENonTemporalCopy(void* pDstAligned32, const void* pSrc, uint64_t byteCount);
extern "C" uint32_t RGIELayerSlicerOpen(const wchar_t* pWideModelPath, uint64_t* pOutFileSize);
extern "C" uint32_t RGIELayerSlicerMapWindow(uint64_t byteOffset, uint64_t byteLength, RGIE_LAYER_WINDOW* pOutWindow);
extern "C" uint32_t RGIELayerSlicerUnmapWindow(RGIE_LAYER_WINDOW* pWindow, uint32_t trimWorkingSet);
extern "C" void RGIELayerSlicerClose();

int main() {
    // 1. Verify PEB & function entry integrity check
    const uint32_t integrity = RGIEVerifyProcessIntegrity(reinterpret_cast<void*>(&RGIELayerSlicerOpen));
    assert((integrity & 2u) == 0); // Bit 1 (inline hook) must be 0

    // 2. Write 512 KiB test file
    const wchar_t* wpath = L"build\\slicer_verify_512k.bin";
    {
        std::ofstream ofs("build\\slicer_verify_512k.bin", std::ios::binary | std::ios::trunc);
        assert(ofs.is_open());
        std::vector<uint8_t> data(512 * 1024);
        for (size_t i = 0; i < data.size(); ++i) {
            data[i] = static_cast<uint8_t>((i ^ (i >> 8)) & 0xFF);
        }
        ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }

    uint64_t file_size = 0;
    assert(RGIELayerSlicerOpen(wpath, &file_size) == 0);
    assert(file_size == 512ULL * 1024ULL);

    // 3. Map unaligned slice: offset = 70003 (rounds down to 65536, delta = 4467), len = 131079
    RGIE_LAYER_WINDOW win{};
    assert(RGIELayerSlicerMapWindow(70003, 131079, &win) == 0);
    assert(win.AlignedOffset == 65536);
    assert(win.UserSlicePtr == win.MappedBasePtr + 4467);

    // 4. Stream via AVX2 RGIENonTemporalCopy into 32B-aligned buffer
    void* dst = ::VirtualAlloc(nullptr, 262144, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    assert(dst != nullptr);
    RGIENonTemporalCopy(dst, reinterpret_cast<const void*>(win.UserSlicePtr), win.RequestedLength);

    const auto* out_bytes = static_cast<const uint8_t*>(dst);
    for (uint64_t i = 0; i < win.RequestedLength; ++i) {
        const uint64_t idx = 70003 + i;
        const uint8_t expected = static_cast<uint8_t>((idx ^ (idx >> 8)) & 0xFF);
        assert(out_bytes[i] == expected);
    }

    assert(RGIELayerSlicerUnmapWindow(&win, 1) == 0);
    RGIELayerSlicerClose();
    ::VirtualFree(dst, 0, MEM_RELEASE);

    std::printf("PASS: FileSize=%llu AlignedOff=%llu Delta=%llu IntegrityMask=0x%X\n",
        file_size, win.AlignedOffset, (70003ULL - win.AlignedOffset), integrity);
    return 0;
}