; ============================================================================
; RawrXD Fabric Integrity — SHA-256 Verification
; Target: Windows x64 / MASM ml64
;
; Verifies page integrity using Windows CNG (BCrypt) SHA-256.
;
; Public:
;   FabricIntegrityInit     — initialize BCrypt SHA-256 algorithm provider
;   FabricPageVerifySHA256  (RCX=page_id, RDX=expected_digest[32]
;                           -> RAX=1 match, 0 mismatch/failure)
;   FabricIntegrityShutdown — release BCrypt algorithm provider
;
; Page entry (32 bytes, shared with fabric_paging.asm / fabric_residency.asm):
;   +00h QWORD fabric_addr   (virtual address; 0 if EMPTY)
;   +08h QWORD shard_offset
;   +10h DWORD shard_slot
;   +14h DWORD length
;   +18h DWORD state         (0=EMPTY, 1=LOADING, 2=RESIDENT, 3=EVICTING)
;   +1Ch DWORD pin_count
;   +20h DWORD generation
;   +24h DWORD reserved
;
; No third-party dependencies. Uses bcrypt.lib from Windows SDK.
; ============================================================================

option casemap:none

includelib bcrypt.lib

MEM_COMMIT  EQU 1000h
PAGE_READWRITE EQU 4
MEM_RELEASE EQU 8000h

EXTERN BCryptOpenAlgorithmProvider:PROC
EXTERN BCryptGetProperty:PROC
EXTERN BCryptCreateHash:PROC
EXTERN BCryptHashData:PROC
EXTERN BCryptFinishHash:PROC
EXTERN BCryptDestroyHash:PROC
EXTERN BCryptCloseAlgorithmProvider:PROC

; Externals from fabric_paging.asm / fabric_shard_table.asm
EXTERN g_page_table_base:QWORD
EXTERN g_page_capacity:DWORD

PUBLIC FabricIntegrityInit
PUBLIC FabricPageVerifySHA256
PUBLIC FabricIntegrityShutdown

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------

PAGE_SIZE        EQU 32
PAGE_MAX         EQU 65536

SHA256_DIGEST_SIZE EQU 32

PAGE_EMPTY       EQU 0
PAGE_LOADING     EQU 1
PAGE_RESIDENT    EQU 2
PAGE_EVICTING    EQU 3

PAGE_OFF_ADDR          EQU 00h
PAGE_OFF_SHARD_OFFSET  EQU 08h
PAGE_OFF_SHARD_SLOT    EQU 10h
PAGE_OFF_LENGTH        EQU 14h
PAGE_OFF_STATE         EQU 18h
PAGE_OFF_PIN_COUNT     EQU 1Ch
PAGE_OFF_GENERATION    EQU 20h
PAGE_OFF_RESERVED      EQU 24h

BCRYPT_HASH_LENGTH     EQU 00000001h

; ---------------------------------------------------------------------------
; Global state
; ---------------------------------------------------------------------------

.data

ALIGN 8

g_hSHA256Alg   QWORD 0      ; BCrypt algorithm provider handle
g_dwHashLen    DWORD 0      ; hash length (should be 32)

; SHA-256 algorithm identifier (UTF-16LE: "SHA256\0")
g_wszSHA256    DW 53h, 00h   ; S
               DW 48h, 00h   ; H
               DW 41h, 00h   ; A
               DW 57h, 00h   ; W
               DW 32h, 00h   ; 2
               DW 30h, 00h   ; 0
               DW 00h, 00h   ; null terminator

.code

; ============================================================================
; FabricIntegrityInit
;
; Initializes the BCrypt SHA-256 algorithm provider and queries the hash
; length.
;
; Returns:
;   EAX = 0 success, non-zero on failure
; ============================================================================

FabricIntegrityInit PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    ; Open the SHA-256 algorithm provider
    mov rcx, offset g_hSHA256Alg      ; phAlgorithm (output)
    lea rdx, g_wszSHA256              ; pszAlgId = "SHA256"
    xor r8d, r8d                      ; dwFlags = 0
    call BCryptOpenAlgorithmProvider
    test eax, eax
    jnz fii_fail

    ; Query the hash length (BCRYPT_HASH_LENGTH)
    mov rcx, qword ptr g_hSHA256Alg   ; hAlgorithm
    lea rdx, g_dwHashLen              ; pbOutput (output)
    mov edx, BCRYPT_HASH_LENGTH       ; pszProperty
    xor r8d, r8d                      ; pbInput = NULL
    xor r9d, r9d                      ; cbInput = 0
    xor r8d, r8d                      ; pcbResult = NULL
    xor r9d, r9d                      ; dwFlags = 0
    call BCryptGetProperty
    test eax, eax
    jnz fii_close

    ; Verify hash length is 32 bytes
    mov eax, dword ptr g_dwHashLen
    cmp eax, SHA256_DIGEST_SIZE
    jne fii_wrong_size

    xor eax, eax
    jmp fpi_done

fii_wrong_size:
    mov rcx, qword ptr g_hSHA256Alg
    call BCryptCloseAlgorithmProvider
    mov qword ptr g_hSHA256Alg, 0
    mov eax, 1
    jmp fpi_done

fii_close:
    mov qword ptr g_hSHA256Alg, 0
    mov eax, 1
    jmp fpi_done

fii_fail:
    mov eax, 2

fpi_done:
    add rsp, 48h
    ret
FabricIntegrityInit ENDP

; ============================================================================
; FabricPageVerifySHA256
;
; RCX = page_id (DWORD)
; RDX = pointer to expected 32-byte SHA-256 digest
;
; Returns:
;   EAX = 1 if digest matches, 0 on mismatch or failure
;
; Reads the page data from fabric memory (via the page entry's fabric_addr),
; computes SHA-256, and compares against the expected digest.
; ============================================================================

FabricPageVerifySHA256 PROC FRAME
    push rbx
    push rsi
    push rdi
    push r12
    sub rsp, 88h
    .allocstack 88h
    .endprolog

    ; Save register args
    mov qword ptr [rsp+80h], rcx    ; page_id
    mov qword ptr [rsp+88h], rdx    ; expected_digest pointer

    mov r12d, ecx                   ; r12 = page_id
    mov r13, rdx                    ; r13 = expected_digest pointer

    ; Validate page_id
    cmp r12d, dword ptr g_page_capacity
    jae fps_fail

    ; Compute page entry address
    mov rax, qword ptr g_page_table_base
    test rax, rax
    jz  fps_fail

    mov rax, r12
    imul rax, PAGE_SIZE
    add rax, qword ptr g_page_table_base
    jc  fps_fail
    mov rsi, rax                    ; rsi = page entry address

    ; Check state == RESIDENT
    cmp dword ptr [rsi + PAGE_OFF_STATE], PAGE_RESIDENT
    jne fps_fail

    ; Get fabric address
    mov rax, qword ptr [rsi + PAGE_OFF_ADDR]
    test rax, rax
    jz  fps_fail
    mov rbx, rax                    ; rbx = fabric buffer address

    ; Get length
    mov eax, dword ptr [rsi + PAGE_OFF_LENGTH]
    test eax, eax
    jz  fps_fail
    mov r14d, eax                   ; r14d = length

    ; BCryptCreateHash
    mov rcx, qword ptr g_hSHA256Alg   ; hAlgorithm
    lea rdx, [rsp+20h]                ; phHash (output)
    xor r8d, r8d                      ; pbSecret = NULL
    xor r9d, r9d                      ; cbSecret = 0
    mov qword ptr [rsp+40h], 0        ; pbInit (NULL)
    xor r8d, r8d                      ; cbInit = 0
    call BCryptCreateHash
    test eax, eax
    jnz fps_destroy_fail

    mov rdi, qword ptr [rsp+20h]      ; rdi = hHash

    ; BCryptHashData (single call with entire page data)
    mov rcx, rdi                      ; hHash
    mov rdx, rbx                      ; pbInput = fabric buffer
    mov r8d, r14d                     ; cbInput = length
    xor r9d, r9d                      ; dwFlags = 0
    call BCryptHashData
    test eax, eax
    jnz fps_destroy_fail

    ; BCryptFinishHash
    mov rcx, rdi                      ; hHash
    lea rdx, [rsp+40h]                ; pbOutput (output, 32 bytes)
    mov edx, SHA256_DIGEST_SIZE       ; cbOutput
    xor r8d, r8d                      ; pbInput = NULL
    xor r9d, r9d                      ; cbInput = 0
    xor r9d, r9d                      ; dwFlags = 0
    call BCryptFinishHash
    test eax, eax
    jnz fps_destroy_fail

    ; Compare computed hash (at [rsp+40h]) with expected digest (r13)
    mov rcx, qword ptr [rsp+40h]      ; computed hash pointer
    mov rdx, r13                      ; expected digest pointer
    mov r8d, 32                       ; compare 32 bytes

    ; Byte-by-byte comparison
    xor r9d, r9d                      ; r9d = index
fps_compare_loop:
    cmp r9d, r8d
    je  fps_match                     ; all bytes compared

    mov rax, rcx           ; address of computed byte
    add rax, r9
    movzx eax, byte ptr [rax]
    mov r10, rdx           ; address of expected byte
    add r10, r9
    movzx r10d, byte ptr [r10]
    cmp al, r10b

    inc r9d
    jmp fps_compare_loop

fps_match:
    ; Hashes match
    mov rcx, rdi               ; hHash
    call BCryptDestroyHash
    mov eax, 1
    jmp fps_done

fps_mismatch:
    ; Hash mismatch
    mov rcx, rdi               ; hHash
    call BCryptDestroyHash
    xor eax, eax
    jmp fps_done

fps_destroy_fail:
    ; Destroy hash if created
    cmp qword ptr [rsp+20h], 0
    je  fps_fail
    mov rcx, qword ptr [rsp+20h]
    call BCryptDestroyHash
    xor eax, eax

fps_done:
    add rsp, 88h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

fps_fail:
    xor eax, eax
    add rsp, 88h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricPageVerifySHA256 ENDP

; ============================================================================
; FabricIntegrityShutdown
;
; Releases the BCrypt algorithm provider.
;
; Returns:
;   EAX = 0 success
; ============================================================================

FabricIntegrityShutdown PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov rcx, qword ptr g_hSHA256Alg
    test rcx, rcx
    jz  fis_done

    call BCryptCloseAlgorithmProvider
    mov qword ptr g_hSHA256Alg, 0

fis_done:
    xor eax, eax
    add rsp, 48h
    ret
FabricIntegrityShutdown ENDP

END
