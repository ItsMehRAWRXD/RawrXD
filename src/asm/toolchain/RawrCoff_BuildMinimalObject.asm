; RawrCoff_BuildMinimalObject.asm — Minimal COFF object writer
; x64 MASM / ML64 compatible, no external dependencies
; FIX: Buffer pointer preserved in R12 (no stack read of return address)
; Signature (__fastcall):
;   RCX = dst COFF output buffer
;   RDX = dst buffer capacity (bytes, must be >= code_size + 60)
;   R8  = src machine code ptr
;   R9  = code_size (bytes)
; Returns: RAX = total COFF object size in bytes, or 0 if capacity insufficient

option casemap:none

.code

; B17.02/B17.03: RawrCoff_BuildMinimalObject is implemented canonically in
; rawr_native_toolchain_unified.asm. This file declares it as external;
; no duplicate definition is emitted here.
EXTERNDEF RawrCoff_BuildMinimalObject:PROC

END

END