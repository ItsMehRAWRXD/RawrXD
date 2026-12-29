; ==============================================================================
; rawr_b288_native_asm_linker_pe.asm
; Pure x64 MASM (ml64.exe) - B288 Native Assembler, Symbol Resolver & PE64
; ==============================================================================
option casemap:none

IMAGE_FILE_MACHINE_AMD64            equ 8664h
IMAGE_FILE_EXECUTABLE_IMAGE         equ 0002h
IMAGE_FILE_LARGE_ADDRESS_AWARE      equ 0020h
IMAGE_SUBSYSTEM_WINDOWS_CUI         equ 3
IMAGE_SCN_CNT_CODE                  equ 00000020h
IMAGE_SCN_MEM_EXECUTE               equ 20000000h
IMAGE_SCN_MEM_READ                  equ 40000000h

.code

; ==============================================================================
; B288_AssembleAndBuildPe64
; RCX = ptr to ASCII source buffer (supports "mov rax, <imm>", "call <lbl>",
;       "<lbl>:", "ret")
; RDX = source length
; R8  = dst PE32+ output buffer (must be >= 1024 bytes)
; R9  = dst PE32+ capacity
; Returns RAX = emitted PE32+ byte size (1024), or 0 on syntax/capacity error.
; ==============================================================================
; B17.02/B17.03: B288_AssembleAndBuildPe64 is implemented canonically in
; rawr_native_toolchain_unified.asm. This file declares it as external;
; no duplicate definition is emitted here.
EXTERNDEF B288_AssembleAndBuildPe64:PROC

end