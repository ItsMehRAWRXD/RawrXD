; ============================================================================
; fabric_integrity.asm — CNG SHA-256 Page & Streaming Verification (x64 MASM)
; ============================================================================
; Repaired in place + streaming SHA-256 for multi-GiB tensors and manifests:
;   - BCryptGetProperty with UTF-16LE L"HashDigestLength"
;   - BCryptCreateHash (Windows 7+ CNG auto-allocated hash object)
;   - FabricComputeSHA256(buf, len, out32)
;   - FabricSha256Begin / FabricSha256Update / FabricSha256Finish / FabricSha256Abort
;   - FabricPageVerifySHA256(page_id, expected_digest) with constant-time compare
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
EXTERN FabricShardTableReadAt:PROC
EXTERN FabricShardTableGetSize:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC

EXTERN g_page_table_base:QWORD
EXTERN g_page_capacity:DWORD

includelib bcrypt.lib

PUBLIC FabricIntegrityInit
PUBLIC FabricComputeSHA256
PUBLIC FabricSha256Begin
PUBLIC FabricSha256Update
PUBLIC FabricSha256Finish
PUBLIC FabricSha256Abort
PUBLIC FabricPageVerifySHA256
PUBLIC FabricIntegrityShutdown
PUBLIC FabricHashShardSHA256

.data
ALIGN 8
g_hSHA256Alg    QWORD 0
g_dwHashLen     DWORD 0

ALIGN 2
g_wszSHA256     WORD 'S','H','A','2','5','6',0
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

    lea rcx, [g_hSHA256Alg]
    lea rdx, [g_wszSHA256]
    xor r8d, r8d
    xor r9d, r9d
    call BCryptOpenAlgorithmProvider
    test eax, eax
    jnz fii_fail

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

; int FabricSha256Begin(void** hHashOut) -> 1 ok, 0 fail
; Entry RSP: 8 mod 16. sub rsp, 48h -> RSP 0 mod 16.
FabricSha256Begin PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    cmp qword ptr [g_hSHA256Alg], 0
    je  fsb_fail
    test rcx, rcx
    jz  fsb_fail

    mov qword ptr [rcx], 0
    mov rdx, rcx                    ; phHash
    mov rcx, qword ptr [g_hSHA256Alg]
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    mov dword ptr [rsp+28h], 0
    mov dword ptr [rsp+30h], 0
    call BCryptCreateHash
    test eax, eax
    jnz fsb_fail

    mov eax, 1
    add rsp, 48h
    ret
fsb_fail:
    xor eax, eax
    add rsp, 48h
    ret
FabricSha256Begin ENDP

; int FabricSha256Update(void* hHash, const void* buf, uint32_t len) -> 1 ok, 0 fail
; Entry RSP: 8 mod 16. sub rsp, 28h -> RSP 0 mod 16.
FabricSha256Update PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    test rcx, rcx
    jz  fsu_fail
    test r8d, r8d
    jz  fsu_ok
    test rdx, rdx
    jz  fsu_fail

    xor r9d, r9d
    call BCryptHashData
    test eax, eax
    jnz fsu_fail
fsu_ok:
    mov eax, 1
    add rsp, 28h
    ret
fsu_fail:
    xor eax, eax
    add rsp, 28h
    ret
FabricSha256Update ENDP

; int FabricSha256Finish(void* hHash, uint8_t out32[32]) -> 1 ok, 0 fail
; Always destroys hHash.
; Entry RSP: 8 mod 16. 2 pushes (16B) + 28h (40B) = 56B -> RSP 0 mod 16.
FabricSha256Finish PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    test rcx, rcx
    jz  fsf_fail
    mov rbx, rcx                    ; hHash
    test rdx, rdx
    jz  fsf_destroy_fail

    mov r8d, SHA256_DIGEST_SIZE
    xor r9d, r9d
    call BCryptFinishHash
    mov esi, eax                    ; NTSTATUS

    mov rcx, rbx
    call BCryptDestroyHash

    test esi, esi
    jnz fsf_fail
    mov eax, 1
    add rsp, 28h
    pop rsi
    pop rbx
    ret

fsf_destroy_fail:
    mov rcx, rbx
    call BCryptDestroyHash
fsf_fail:
    xor eax, eax
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FabricSha256Finish ENDP

; void FabricSha256Abort(void* hHash)
; Entry RSP: 8 mod 16. sub rsp, 28h -> RSP 0 mod 16.
FabricSha256Abort PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    test rcx, rcx
    jz  fsa_done
    call BCryptDestroyHash
fsa_done:
    add rsp, 28h
    ret
FabricSha256Abort ENDP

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

    mov rcx, rdi
    mov rdx, rsi
    mov r8d, ebx
    xor r9d, r9d
    call BCryptHashData
    test eax, eax
    jnz fcs_destroy_fail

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

    lea rsi, [rsp+20h]
    mov rdi, r12
    xor ecx, ecx
    xor ebx, ebx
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
    jnz fpv_fail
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


; ============================================================================
; int FabricHashShardSHA256(uint32_t shard_slot, uint8_t out32[32]) -> 1 ok, 0 fail
; Streams the ENTIRE shard file (offset 0 .. file_size) through FabricShardTableReadAt
; in 64 KiB chunks into CNG streaming SHA-256. Bounded memory: one 64 KiB buffer.
; Entry RSP: 8 mod 16. 6 pushes (48B) + 58h (88B) = 136B -> RSP 0 mod 16.
;   [rsp+20h] 5th arg slot for ReadAt
;   [rsp+30h] file_size
;   [rsp+38h] bytes_read
;   [rsp+40h] hHash
;   [rsp+48h] saved out32
; ============================================================================
FabricHashShardSHA256 PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    sub rsp, 58h
    .allocstack 58h
    .endprolog

    cmp qword ptr [g_hSHA256Alg], 0
    je  fhs_fail
    test rdx, rdx
    jz  fhs_fail
    mov qword ptr [rsp+48h], rdx
    mov r12d, ecx                   ; shard_slot
    mov qword ptr [rsp+40h], 0      ; hHash
    xor r13, r13                    ; buffer ptr

    mov ecx, r12d
    lea rdx, [rsp+30h]
    call FabricShardTableGetSize
    test eax, eax
    jz  fhs_fail
    cmp qword ptr [rsp+30h], 0
    je  fhs_fail

    xor ecx, ecx
    mov edx, 10000h                 ; 64 KiB
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fhs_fail
    mov r13, rax

    lea rcx, [rsp+40h]
    call FabricSha256Begin
    test eax, eax
    jz  fhs_free_fail
    mov rdi, qword ptr [rsp+40h]

    xor rsi, rsi                    ; offset
fhs_loop:
    mov r14, qword ptr [rsp+30h]
    sub r14, rsi                    ; remaining
    jz  fhs_finish
    cmp r14, 10000h
    jbe fhs_len_ok
    mov r14, 10000h
fhs_len_ok:
    mov qword ptr [rsp+38h], 0
    lea rax, [rsp+38h]
    mov qword ptr [rsp+20h], rax
    mov ecx, r12d
    mov rdx, rsi
    mov r8, r13
    mov r9d, r14d
    call FabricShardTableReadAt
    test eax, eax
    jz  fhs_abort
    cmp qword ptr [rsp+38h], r14
    jne fhs_abort

    mov rcx, rdi
    mov rdx, r13
    mov r8d, r14d
    call FabricSha256Update
    test eax, eax
    jz  fhs_abort

    add rsi, r14
    jmp fhs_loop

fhs_finish:
    mov rcx, rdi
    mov rdx, qword ptr [rsp+48h]
    call FabricSha256Finish
    mov ebx, eax
    mov rcx, r13
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, ebx
    jmp fhs_ret

fhs_abort:
    mov rcx, rdi
    call FabricSha256Abort
fhs_free_fail:
    mov rcx, r13
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
fhs_fail:
    xor eax, eax
fhs_ret:
    add rsp, 58h
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricHashShardSHA256 ENDP

END
