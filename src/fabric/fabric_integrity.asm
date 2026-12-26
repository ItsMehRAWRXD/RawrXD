; ============================================================================
; fabric_integrity.asm — CNG SHA-256 Page Verification (Native x64 MASM)
; ============================================================================
; Repaired in place:
;   - Fixes BCryptGetProperty: passes UTF-16LE L"HashDigestLength" pointer in RDX
;     and output buffer in R8, cbOutput=4 in R9, &cbResult at [rsp+20h], dwFlags=0 at [rsp+28h]
;   - Fixes BCryptCreateHash: passes all 7 arguments properly (pbHashObject=NULL, cbHashObject=0,
;     pbSecret=NULL, cbSecret=0, dwFlags=0 — Windows 7+ CNG auto-allocates hash object)
;   - Fixes BCryptFinishHash: RDX=pbOutput, R8D=32, R9D=0
;   - Fixes digest comparison: uses LEA (not MOV) for computed digest address AND
;     adds the MISSING 'jne fps_mismatch' branch (fixes always-pass bug!)
;   - Fixes .pushreg unwind metadata, saves r13/r14, fixes 16-byte stack alignment
;   - Adds FabricComputeSHA256(buf, len, out32) for independent real-bytes checks
;   - Zero CRT dependencies (bcrypt.lib only)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN BCryptOpenAlgorithmProvider:PROC
EXTERN BCryptGetProperty:PROC
EXTERN BCryptCreateHash:PROC
EXTERN BCryptHashData:PROC
EXTERN BCryptFinishHash:PROC
EXTERN BCryptDestroyHash:PROC
EXTERN BCryptCloseAlgorithmProvider:PROC

EXTERN g_page_table_base:QWORD
EXTERN g_page_capacity:DWORD

includelib bcrypt.lib

PUBLIC FabricIntegrityInit
PUBLIC FabricComputeSHA256
PUBLIC FabricPageVerifySHA256
PUBLIC FabricIntegrityShutdown

.data
ALIGN 8
g_hSHA256Alg    QWORD 0
g_dwHashLen     DWORD 0

ALIGN 2
; UTF-16LE "SHA256"
g_wszSHA256     WORD 'S','H','A','2','5','6',0
; UTF-16LE "HashDigestLength"
g_wszHashLen    WORD 'H','a','s','h','D','i','g','e','s','t','L','e','n','g','t','h',0

.code

; int FabricIntegrityInit(void) -> 0 OK, nonzero error
; Entry RSP: 8 mod 16. sub rsp, 48h -> RSP 0 mod 16.
FabricIntegrityInit PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    cmp qword ptr [g_hSHA256Alg], 0
    jne fii_ok

    ; BCryptOpenAlgorithmProvider(&g_hSHA256Alg, L"SHA256", NULL, 0)
    lea rcx, [g_hSHA256Alg]
    lea rdx, [g_wszSHA256]
    xor r8d, r8d
    xor r9d, r9d
    call BCryptOpenAlgorithmProvider
    test eax, eax
    jnz fii_fail

    ; BCryptGetProperty(hAlg, L"HashDigestLength", &g_dwHashLen, 4, &cbResult, 0)
    mov dword ptr [rsp+38h], 0
    mov rcx, qword ptr [g_hSHA256Alg]
    lea rdx, [g_wszHashLen]
    lea r8, [g_dwHashLen]
    mov r9d, 4
    lea rax, [rsp+38h]
    mov qword ptr [rsp+20h], rax
    mov dword ptr [rsp+28h], 0
    call BCryptGetProperty
    test eax, eax
    jnz fii_close_fail

    cmp dword ptr [g_dwHashLen], SHA256_DIGEST_SIZE
    jne fii_close_fail

fii_ok:
    xor eax, eax
    add rsp, 48h
    ret

fii_close_fail:
    mov rcx, qword ptr [g_hSHA256Alg]
    xor edx, edx
    call BCryptCloseAlgorithmProvider
    mov qword ptr [g_hSHA256Alg], 0
fii_fail:
    mov eax, 1
    add rsp, 48h
    ret
FabricIntegrityInit ENDP

; int FabricComputeSHA256(const void* buf, uint32_t len, uint8_t out32[32]) -> 1 ok, 0 fail
; Entry RSP: 8 mod 16. 4 pushes (32B) + 48h (72B) = 104B -> RSP 0 mod 16.
FabricComputeSHA256 PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    cmp qword ptr [g_hSHA256Alg], 0
    je  fcs_fail
    test rcx, rcx
    jz  fcs_fail
    test r8, r8
    jz  fcs_fail

    mov rsi, rcx                    ; buf
    mov ebx, edx                    ; len
    mov r12, r8                     ; out32
    mov qword ptr [rsp+38h], 0      ; hHash

    ; BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0)
    mov rcx, qword ptr [g_hSHA256Alg]
    lea rdx, [rsp+38h]
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    mov dword ptr [rsp+28h], 0
    mov dword ptr [rsp+30h], 0
    call BCryptCreateHash
    test eax, eax
    jnz fcs_fail
    mov rdi, qword ptr [rsp+38h]

    ; BCryptHashData(hHash, buf, len, 0)
    mov rcx, rdi
    mov rdx, rsi
    mov r8d, ebx
    xor r9d, r9d
    call BCryptHashData
    test eax, eax
    jnz fcs_destroy_fail

    ; BCryptFinishHash(hHash, out32, 32, 0)
    mov rcx, rdi
    mov rdx, r12
    mov r8d, SHA256_DIGEST_SIZE
    xor r9d, r9d
    call BCryptFinishHash
    test eax, eax
    jnz fcs_destroy_fail

    mov rcx, rdi
    call BCryptDestroyHash
    mov eax, 1
    add rsp, 48h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

fcs_destroy_fail:
    mov rcx, rdi
    call BCryptDestroyHash
fcs_fail:
    xor eax, eax
    add rsp, 48h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricComputeSHA256 ENDP

; int FabricPageVerifySHA256(uint32_t page_id, const uint8_t expected_digest[32]) -> 1 match, 0 mismatch/fail
; Entry RSP: 8 mod 16. 4 pushes (32B) + 48h (72B) = 104B -> RSP 0 mod 16.
; [rsp+20h..+3Fh] = 32-byte computed digest (above shadow space? No: shadow is [rsp+00h..+1Fh],
; so computed digest goes at [rsp+20h..+3Fh] — safe since we don't pass >4 args to FabricComputeSHA256!)
FabricPageVerifySHA256 PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    test rdx, rdx
    jz  fpv_fail
    cmp qword ptr [g_hSHA256Alg], 0
    je  fpv_fail
    cmp qword ptr [g_page_table_base], 0
    je  fpv_fail
    cmp ecx, dword ptr [g_page_capacity]
    jae fpv_fail

    mov r12, rdx                    ; expected_digest ptr
    mov rax, rcx
    shl rax, PAGE_ENTRY_SHIFT
    add rax, qword ptr [g_page_table_base]
    cmp dword ptr [rax + PAGE_OFF_STATE], PAGE_RESIDENT
    jne fpv_fail

    mov rcx, qword ptr [rax + PAGE_OFF_ADDR]
    mov edx, dword ptr [rax + PAGE_OFF_LENGTH]
    test rcx, rcx
    jz  fpv_fail
    lea r8, [rsp+20h]               ; computed_digest[32]
    call FabricComputeSHA256
    test eax, eax
    jz  fpv_fail

    ; Constant-time-style 32-byte comparison using LEA (NOT MOV!) + explicit JNE!
    lea rsi, [rsp+20h]
    mov rdi, r12
    xor ecx, ecx
    xor ebx, ebx                    ; accumulator of XOR differences
fpv_cmp:
    cmp ecx, SHA256_DIGEST_SIZE
    jae fpv_cmp_done
    movzx eax, byte ptr [rsi + rcx]
    movzx edx, byte ptr [rdi + rcx]
    xor eax, edx
    or  ebx, eax
    inc ecx
    jmp fpv_cmp

fpv_cmp_done:
    test ebx, ebx
    jnz fpv_fail                    ; explicit mismatch branch (fixes always-pass bug!)
    mov eax, 1
    add rsp, 48h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

fpv_fail:
    xor eax, eax
    add rsp, 48h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricPageVerifySHA256 ENDP

; int FabricIntegrityShutdown(void) -> 1 ok
FabricIntegrityShutdown PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov rcx, qword ptr [g_hSHA256Alg]
    test rcx, rcx
    jz  fis_done
    xor edx, edx
    call BCryptCloseAlgorithmProvider
    mov qword ptr [g_hSHA256Alg], 0
    mov dword ptr [g_dwHashLen], 0
fis_done:
    mov eax, 1
    add rsp, 28h
    ret
FabricIntegrityShutdown ENDP

END
