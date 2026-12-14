; Native RAMF v2/v3 header validator. Does not mutate caller state.
OPTION CASEMAP:NONE

RAMF_OK                 EQU 0
RAMF_ERR_NULL           EQU 1
RAMF_ERR_TRUNCATED      EQU 2
RAMF_ERR_MAGIC          EQU 3
RAMF_ERR_VERSION        EQU 4
RAMF_ERR_HEADER         EQU 5
RAMF_ERR_SIZE           EQU 6
RAMF_ERR_GEOMETRY       EQU 7
RAMF_MAGIC              EQU 464D4152h
RAMF_V2                 EQU 2
RAMF_V3                 EQU 3

.CODE
PUBLIC Genesis_RamfValidateHeader
; RCX=image, RDX=image length -> EAX=status
Genesis_RamfValidateHeader PROC
    test    rcx, rcx
    jz      vh_null
    cmp     rdx, 64
    jb      vh_truncated
    cmp     DWORD PTR [rcx], RAMF_MAGIC
    jne     vh_magic
    movzx   eax, WORD PTR [rcx+4]
    cmp     eax, RAMF_V2
    je      vh_v2
    cmp     eax, RAMF_V3
    je      vh_v3
    mov     eax, RAMF_ERR_VERSION
    ret
vh_v2:
    ; v2 fixed header: six sections and payload origin 0x180.
    cmp     WORD PTR [rcx+6], 6
    jne     vh_header
    cmp     DWORD PTR [rcx+30h], 180h
    jne     vh_geometry
    mov     rax, QWORD PTR [rcx+20h]
    cmp     rax, 180h
    jb      vh_size
    cmp     rax, rdx
    ja      vh_size
    xor     eax, eax
    ret
vh_v3:
    cmp     DWORD PTR [rcx+8], 40h
    jne     vh_header
    cmp     DWORD PTR [rcx+0Ch], 30h
    jne     vh_header
    cmp     WORD PTR [rcx+10h], 0Ch
    jb      vh_header
    cmp     QWORD PTR [rcx+14h], 40h
    jne     vh_geometry
    mov     r8, QWORD PTR [rcx+1Ch]
    cmp     r8, rdx
    ja      vh_size
    cmp     r8, 40h
    jb      vh_size
    mov     eax, DWORD PTR [rcx+10h]
    imul    rax, 30h
    add     rax, 40h
    jc      vh_geometry
    add     rax, 3Fh
    jc      vh_geometry
    and     rax, -40h
    cmp     QWORD PTR [rcx+2Ch], rax
    jb      vh_geometry
    test    QWORD PTR [rcx+2Ch], 3Fh
    jnz     vh_geometry
    cmp     QWORD PTR [rcx+2Ch], rdx
    ja      vh_size
    xor     eax, eax
    ret
vh_null:       mov eax, RAMF_ERR_NULL       ; fall through to return
    ret
vh_truncated:  mov eax, RAMF_ERR_TRUNCATED
    ret
vh_magic:      mov eax, RAMF_ERR_MAGIC
    ret
vh_header:     mov eax, RAMF_ERR_HEADER
    ret
vh_size:       mov eax, RAMF_ERR_SIZE
    ret
vh_geometry:   mov eax, RAMF_ERR_GEOMETRY
    ret
Genesis_RamfValidateHeader ENDP
END
