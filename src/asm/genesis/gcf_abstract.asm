; gcf_abstract.asm - DS008 abstraction
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF GenesisDictIntern:PROC
EXTERNDEF GenesisAim:PROC

.CODE

; GCF_AbstractPattern(pState, pattern, len) -> pattern concept id
GCF_ENTER GCF_AbstractPattern
GCF_CORE GCF_AbstractPattern, rcx
    test    rsi, rsi
    jz      GCF_AbstractPattern_fail
    test    edi, edi
    jz      GCF_AbstractPattern_fail
    mov     rdx, rsi
    mov     r8d, edi
    call    GenesisDictIntern
GCF_LEAVE GCF_AbstractPattern

; GCF_ExtractPattern(pState, concept_id) -> strongest successor or -1
GCF_ENTER GCF_ExtractPattern
GCF_CORE GCF_ExtractPattern, rcx
    mov     edx, esi
    xor     r8d, r8d
    call    GenesisAim
GCF_LEAVE GCF_ExtractPattern

END
