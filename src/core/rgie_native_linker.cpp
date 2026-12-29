// rgie_native_linker.cpp - Implements RgieCoff_AssembleAndLinkInMemory
// Wraps the existing MASM64 native toolchain (RawrNativeAssembleSourceBuffer ->
// RawrCoff_BuildMinimalObject -> RawrPe_BuildExe64) into a single in-memory
// assembly + PE32+ emission call used by rgie_ide_async_bridge.cpp.
//
// Canonical 4-argument Windows x64 MASM64 ABI:
//   RawrNativeAssembleSourceBuffer: RCX=srcUtf8, RDX=srcLen, R8=outCodeBuf, R9=outCodeCap -> RAX=codeBytes (>0) or <=0
//   RawrCoff_BuildMinimalObject:    RCX=outCoffBuf, RDX=outCoffCap, R8=codeBuf, R9=codeBytes -> RAX=coffBytes (>0) or <=0
//   RawrPe_BuildExe64:              RCX=outPeBuf, RDX=outPeCap, R8=codeBuf (raw machine code), R9=codeBytes -> RAX=peBytes (>0) or <=0
#include <cstdint>
#include <cstring>
#include <vector>

extern "C" {
    int64_t __fastcall RawrNativeAssembleSourceBuffer(
        const char* srcUtf8,
        size_t      srcLen,
        uint8_t*    outCodeBuf,
        size_t      outCodeCap);

    int64_t __fastcall RawrCoff_BuildMinimalObject(
        uint8_t*       outCoffBuf,
        size_t         outCoffCap,
        const uint8_t* codeBuf,
        size_t         codeBytes);

    int64_t __fastcall RawrPe_BuildExe64(
        uint8_t*       outPeBuf,
        size_t         outPeCap,
        const uint8_t* codeBuf,
        size_t         codeBytes);
}

// Implements the deferred declaration in masm_cli_compiler.cpp and
// rgie_ide_async_bridge.cpp. Zero external shell-outs — everything runs
// in-process via the MASM toolchain objects linked into the IDE binary.
extern "C" int __fastcall RgieCoff_AssembleAndLinkInMemory(
    const char* asmSourceUtf8,
    size_t      asmLen,
    uint8_t*    outImageBuf,
    size_t      outImageCap,
    size_t*     outImageWritten,
    bool        emitDll)
{
    (void)emitDll; // DLL emission not yet supported by the PE32+ writer

    if (!asmSourceUtf8 || asmLen == 0 || !outImageBuf || !outImageWritten) {
        return -1;
    }

    // Heap-backed buffers (no 1.5 MiB stack frames).
    std::vector<uint8_t> codeBuf(1024 * 1024, 0);
    std::vector<uint8_t> coffBuf(256 * 1024, 0);

    // Stage 1: Assemble source text into raw machine code buffer.
    int64_t codeBytes = RawrNativeAssembleSourceBuffer(
        asmSourceUtf8,
        asmLen,
        codeBuf.data(),
        codeBuf.size());
    if (codeBytes <= 0 || static_cast<size_t>(codeBytes) > codeBuf.size()) {
        return -3; // assembly syntax / capacity failure
    }

    // Stage 2: Emit COFF object from machine code (isolated buffer, informational only).
    int64_t coffBytes = RawrCoff_BuildMinimalObject(
        coffBuf.data(),
        coffBuf.size(),
        codeBuf.data(),
        static_cast<size_t>(codeBytes));
    if (coffBytes <= 0 || static_cast<size_t>(coffBytes) > coffBuf.size()) {
        return -4; // COFF emission failure
    }

    // Stage 3: Emit PE32+ executable directly from raw machine code into the
    // caller-provided output buffer (never pass COFF bytes to RawrPe_BuildExe64).
    int64_t peBytes = RawrPe_BuildExe64(
        outImageBuf,
        outImageCap,
        codeBuf.data(),
        static_cast<size_t>(codeBytes));
    if (peBytes <= 0 || static_cast<size_t>(peBytes) > outImageCap) {
        return -2; // PE32+ emission failure or output buffer too small
    }

    *outImageWritten = static_cast<size_t>(peBytes);
    return 0;
}
