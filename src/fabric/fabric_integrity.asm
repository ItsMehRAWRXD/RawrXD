; ============================================================================
; RawrXD Fabric Integrity - SHA-256 Verification
; Target: Windows x64 / MASM ml64
;
; Verifies page integrity using Windows CNG (BCrypt) SHA-256.
;
; Public:
;   FabricIntegrityInit     -> 0 ok, non-zero on failure
;   FabricPageVerifySHA256  (RCX=page_id, RDX=expected_digest[32])
;                           -> 1 match, 0 mismatch/failure
;   FabricIntegrityShutdown -> 0
;
; Page entry layout is shared with fabric_paging.asm.
; No third-party dependencies. Uses bcrypt.lib from Windows SDK.
; ============================================================================

option casemap:none

includelib bcrypt.lib

EXTERN BCryptOpenAlgorithmProvider:PROC
EXTERN BCryptGetProperty:PROC
EXTERN BCryptCreateHash:PROC
EXTERN BCryptHashData:PROC
EXTERN BCryptFinishHash:PROC
EXTERN BCryptDestroyHash:PROC
EXTERN BCryptCloseAlgorithmProvider:PROC

EXTERN g_page_table_base:QWORD
EXTERN g_page_capacity:DWORD

PUBLIC FabricIntegrityInit
PUBLIC FabricPageVerifySHA256
PUBLIC FabricIntegrityShutdown

PAGE_ENTRY_SHIFT   EQU 5
SHA256_DIGEST_SIZE EQU 32
PAGE_RESIDENT      EQU 2
PAGE_OFF_ADDR      EQU 00h
PAGE_OFF_LENGTH    EQU 14h
PAGE_OFF_STATE     EQU 18h

.data
ALIGN 8
g_hSHA256Alg   QWORD 0
g_dwHashLen    DWORD 0
g_cbResult     DWORD 0
g_wszSHA256    DW 'S','H','A','2','5','6',0
g_wszHashLen   DW 'H','a','s','h','D','i','g','e','s','t','L','e','n','g','t','h',0

.code

FabricIntegrityInit PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog

    cmp qword ptr g_hSHA256Alg, 0
    jne fii_ok

    lea rcx, g_hSHA256Alg
    lea rdx, g_wszSHA256
    xor r8d, r8d
    xor r9d, r9d
    call BCryptOpenAlgorithmProvider
    test eax, eax
    jnz fii_fail

    mov rcx, qword ptr g_hSHA256Alg
    lea rdx, g_wszHashLen
    lea r8, g_dwHashLen
    mov r9d, 4
    lea rax, g_cbResult
    mov qword ptr [rsp+20h], rax
    mov qword ptr [rsp+28h], 0
    call BCryptGetProperty
    test eax, eax
    jnz fii_close
    cmp dword ptr g_dwHashLen, SHA256_DIGEST_SIZE
    jne fii_close

fii_ok:
    xor eax, eax
    jmp fii_done
fii_close:
    mov rcx, qword ptr g_hSHA256Alg
    xor edx, edx
    call BCryptCloseAlgorithmProvider
    mov qword ptr g_hSHA256Alg, 0
    mov eax, 1
    jmp fii_done
fii_fail:
    mov qword ptr g_hSHA256Alg, 0
    mov eax, 2
fii_done:
    add rsp, 38h
    ret
FabricIntegrityInit ENDP

FabricPageVerifySHA256 PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 78h
    .allocstack 78h
    .endprolog

    mov rsi, rdx                      ; expected digest
    test rsi, rsi
    jz fps_fail
    cmp qword ptr g_hSHA256Alg, 0
    je fps_fail
    mov ecx, ecx
    cmp ecx, dword ptr g_page_capacity
    jae fps_fail
    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz fps_fail
    shl rcx, PAGE_ENTRY_SHIFT
    add rax, rcx
    cmp dword ptr [rax+PAGE_OFF_STATE], PAGE_RESIDENT
    jne fps_fail
    mov rbx, qword ptr [rax+PAGE_OFF_ADDR]
    test rbx, rbx
    jz fps_fail
    mov r12d, dword ptr [rax+PAGE_OFF_LENGTH]
    test r12d, r12d
    jz fps_fail

    mov rcx, qword ptr g_hSHA256Alg
    lea rdx, [rsp+40h]
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    mov qword ptr [rsp+30h], 0
    call BCryptCreateHash
    test eax, eax
    jnz fps_fail
    mov rdi, qword ptr [rsp+40h]

    mov rcx, rdi
    mov rdx, rbx
    mov r8d, r12d
    xor r9d, r9d
    call BCryptHashData
    test eax, eax
    jnz fps_mismatch

    mov rcx, rdi
    lea rdx, [rsp+48h]
    mov r8d, SHA256_DIGEST_SIZE
    xor r9d, r9d
    call BCryptFinishHash
    test eax, eax
    jnz fps_mismatch

    xor ecx, ecx
fps_compare_loop:
    mov al, byte ptr [rsp+rcx+48h]
    cmp al, byte ptr [rsi+rcx]
    jne fps_mismatch
    inc ecx
    cmp ecx, SHA256_DIGEST_SIZE
    jb fps_compare_loop

    mov ebx, 1
    jmp fps_destroy
fps_mismatch:
    xor ebx, ebx
fps_destroy:
    mov rcx, rdi
    call BCryptDestroyHash
    mov eax, ebx
    jmp fps_done
fps_fail:
    xor eax, eax
fps_done:
    add rsp, 78h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricPageVerifySHA256 ENDP

FabricIntegrityShutdown PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rcx, qword ptr g_hSHA256Alg
    test rcx, rcx
    jz fis_done
    xor edx, edx
    call BCryptCloseAlgorithmProvider
    mov qword ptr g_hSHA256Alg, 0
fis_done:
    xor eax, eax
    add rsp, 28h
    ret
FabricIntegrityShutdown ENDP

END
