; Version-only RAMF dispatch. No version-specific fields are read before routing.
OPTION CASEMAP:NONE

RAMF_DISPATCH_OK          EQU 0
RAMF_DISPATCH_NULL        EQU 1
RAMF_DISPATCH_TRUNCATED   EQU 2
RAMF_DISPATCH_BAD_MAGIC   EQU 3
RAMF_DISPATCH_UNSUPPORTED EQU 4
RAMF_MAGIC                 EQU 464D4152h
RAMF_V2                   EQU 2
RAMF_V3                   EQU 3

.CODE
PUBLIC Genesis_RamfDispatch
; RCX=image, RDX=byte length, R8=optional WORD* version_out
; EAX=dispatch status; version_out is written only after validation.
Genesis_RamfDispatch PROC
    test    rcx, rcx
    jz      short dispatch_null
    cmp     rdx, 6
    jb      short dispatch_truncated
    cmp     DWORD PTR [rcx], RAMF_MAGIC
    jne     short dispatch_bad_magic
    movzx   eax, WORD PTR [rcx+4]
    cmp     eax, RAMF_V2
    je      short dispatch_supported
    cmp     eax, RAMF_V3
    je      short dispatch_supported
    mov     eax, RAMF_DISPATCH_UNSUPPORTED
    ret
dispatch_supported:
    test    r8, r8
    jz      short dispatch_ok
    mov     WORD PTR [r8], ax
dispatch_ok:
    xor     eax, eax
    ret
dispatch_null:
    mov     eax, RAMF_DISPATCH_NULL
    ret
dispatch_truncated:
    mov     eax, RAMF_DISPATCH_TRUNCATED
    ret
dispatch_bad_magic:
    mov     eax, RAMF_DISPATCH_BAD_MAGIC
    ret
Genesis_RamfDispatch ENDP
END
