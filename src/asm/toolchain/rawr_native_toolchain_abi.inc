; ==============================================================================
; rawr_native_toolchain_abi.inc
; Canonical Windows x64 MASM ABI declarations for rawr_native_toolchain_unified.asm
;
; Shared across MASM source (EXTERNDEF) and C++ (extern "C") consumers.
; All pointers are QWORD (8-byte) on x64; all integer params/returns are 64-bit.
;
; Calling convention: Windows x64 (__fastcall)
;   Arg1 = RCX, Arg2 = RDX, Arg3 = R8, Arg4 = R9
;   Return = RAX
;   Nonvolatile: RBX, RBP, RDI, RSI, R12-R15, XMM6-XMM15
;   Shadow space: 32 bytes (caller-allocated)
;   Stack alignment: RSP % 16 == 0 at every call site
; ==============================================================================
option casemap:none

; Machine-code encoder functions
EXTERNDEF RawrEnc_EmitMovRegImm64:PROC
;   RCX = dst buffer, RDX = capacity, R8 = offset, R9 = imm64
;   [rsp+40] = regIndex; Returns RAX = updated offset or -1

EXTERNDEF RawrEnc_EmitCallRel32:PROC
;   RCX = dst buffer, RDX = capacity, R8 = offset, R9D = rel32 displacement
;   Returns RAX = updated offset or -1

EXTERNDEF RawrEnc_EmitRet:PROC
;   RCX = dst buffer, RDX = capacity, R8 = offset
;   Returns RAX = updated offset or -1

; COFF / PE32+ object writer functions
EXTERNDEF RawrCoff_BuildMinimalObject:PROC
;   RCX = dst COFF buffer, RDX = capacity, R8 = code buf, R9 = code size
;   Returns RAX = total COFF byte size or 0

EXTERNDEF RawrPe_BuildExe64:PROC
;   RCX = dst PE buffer, RDX = capacity, R8 = code buf, R9 = code size
;   Returns RAX = total PE32+ byte size or 0

EXTERNDEF RawrNativeLinkMultiObjectToPe64:PROC
;   RCX = array of code ptrs, RDX = array of code sizes, R8D = count, R9 = dst PE buf
;   [rsp+40] = dst PE capacity; Returns RAX = total PE byte size or 0

; Unified entry point (B288)
EXTERNDEF B288_AssembleAndBuildPe64:PROC
;   RCX = src text, RDX = src len, R8 = dst PE buf, R9 = dst PE capacity
;   Returns RAX = total PE byte size (>0 on success) or 0

; Win32 heap APIs used by B288_AssembleAndBuildPe64 (scratch buffers)
EXTERNDEF GetProcessHeap:PROC
EXTERNDEF HeapAlloc:PROC
EXTERNDEF HeapFree:PROC

; ==============================================================================
; Parameter width verification (all QWORD on x64)
; ==============================================================================
;   const char*  srcUtf8   -> RCX   (QWORD pointer)
;   size_t       srcLen    -> RDX   (QWORD)
;   uint8_t*     outCodeBuf -> R8   (QWORD pointer)
;   size_t       outCodeCap -> R9   (QWORD)
;   Return:    int64_t     -> RAX   (QWORD)
; ==============================================================================
