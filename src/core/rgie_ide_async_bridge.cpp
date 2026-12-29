#include "rgie_ide_async_bridge.hpp"
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <memory>
#include <vector>
#include <windows.h>

// External MASM64 COFF/PE linker entry point (defined in masm_cli_compiler.cpp)
extern "C" {
    int __fastcall RgieCoff_AssembleAndLinkInMemory(
        const char* asmSourceUtf8,
        size_t asmLen,
        uint8_t* outImageBuf,
        size_t outImageCap,
        size_t* outImageWritten,
        bool emitDll);
}

namespace {

// Simple in-memory assembler wrapper - wraps RgieCoff_AssembleAndLinkInMemory
// with a buffer allocation and error handling.
bool AssembleAndLinkAsmSource(const std::string& asmSource, std::string& outImage) {
    constexpr size_t kMaxImageBytes = 16 * 1024 * 1024; // 16 MB max
    std::vector<uint8_t> imageBuf(kMaxImageBytes, 0);
    size_t bytesWritten = 0;

    int rc = RgieCoff_AssembleAndLinkInMemory(
        asmSource.data(),
        asmSource.size(),
        imageBuf.data(),
        imageBuf.size(),
        &bytesWritten,
        false // emitDll = false (EXE)
    );

    if (rc != 0 || bytesWritten == 0) {
        return false;
    }

    outImage.assign(reinterpret_cast<const char*>(imageBuf.data()), bytesWritten);
    return true;
}

} // namespace

bool DispatchRgieCognitiveAsync(HWND hwndTarget, uint32_t commandId, const std::string& inputUtf8) {
    // Assemble and link the input as a native PE32+ image
    std::string peImage;
    bool assembleOk = AssembleAndLinkAsmSource(inputUtf8, peImage);

    std::string result;
    if (assembleOk) {
        // Success - report the emitted binary size
        char statusBuf[256];
        snprintf(reinterpret_cast<char*>(&statusBuf[0]), sizeof(statusBuf),
                 "[NativeMASM] Assembled %zu bytes -> PE32+ image OK", peImage.size());
        result = statusBuf;
    } else {
        // Failure - report error
        result = "[NativeMASM] Assembly/link failed";
    }

    // Post completion message back to the IDE window
    if (hwndTarget && IsWindow(hwndTarget)) {
        std::string* resultCopy = new std::string(result);
        PostMessageW(hwndTarget, WM_APP_RGIE_COGNITIVE_DONE,
                     static_cast<WPARAM>(commandId),
                     reinterpret_cast<LPARAM>(resultCopy));
    }

    return assembleOk;
}
