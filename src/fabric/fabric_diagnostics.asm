; ============================================================================
; fabric_diagnostics.asm — Machine-Readable JSON Receipt Emitter (x64 MASM)
; ============================================================================
; Pure Win32 (zero CRT) JSON emitter for NU-3200 runtime receipts.
; Explicitly keeps all 8 required measurements separate:
;   1. logical_capacity_bytes
;   2. physical_storage_bytes
;   3. unique_source_bytes
;   4. encoded_tensor_bytes
;   5. element_count
;   6. parameter_count
;   7. resident_params
;   8. inference_reachable_params
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN FlushFileBuffers:PROC
EXTERN CloseHandle:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC

includelib kernel32.lib

PUBLIC FabricDiagWriteReceiptW

.data
szOpenBrace     BYTE "{",10,0
szCloseBrace    BYTE "}",10,0
szCommaNl       BYTE ",",10,0
szNl            BYTE 10,0

szK0  BYTE '  "logical_capacity_bytes": ',0
szK1  BYTE '  "physical_storage_bytes": ',0
szK2  BYTE '  "unique_source_bytes": ',0
szK3  BYTE '  "encoded_tensor_bytes": ',0
szK4  BYTE '  "element_count": ',0
szK5  BYTE '  "parameter_count": ',0
szK6  BYTE '  "resident_params": ',0
szK7  BYTE '  "inference_reachable_params": ',0
szK8  BYTE '  "shard_count": ',0
szK9  BYTE '  "tensor_count": ',0
szK10 BYTE '  "committed_tx": ',0
szK11 BYTE '  "rolled_back_tx": ',0
szK12 BYTE '  "replayed_ops": ',0
szK13 BYTE '  "alloc_peak_bytes": ',0
szK14 BYTE '  "alloc_used_bytes": ',0
szK15 BYTE '  "status_flags": ',0

ALIGN 8
g_DiagKeys:
    QWORD OFFSET szK0
    QWORD OFFSET szK1
    QWORD OFFSET szK2
    QWORD OFFSET szK3
    QWORD OFFSET szK4
    QWORD OFFSET szK5
    QWORD OFFSET szK6
    QWORD OFFSET szK7
    QWORD OFFSET szK8
    QWORD OFFSET szK9
    QWORD OFFSET szK10
    QWORD OFFSET szK11
    QWORD OFFSET szK12
    QWORD OFFSET szK13
    QWORD OFFSET szK14
    QWORD OFFSET szK15
DIAG_FIELD_COUNT EQU 16

.code

; ============================================================================
; Internal: char* AppendCStr(char* dst, const char* src) -> returns new dst
; Leaf procedure
; ============================================================================
AppendCStr PROC
    mov rax, rcx
acs_loop:
    mov r8b, byte ptr [rdx]
    test r8b, r8b
    jz  acs_done
    mov byte ptr [rax], r8b
    inc rax
    inc rdx
    jmp acs_loop
acs_done:
    ret
AppendCStr ENDP

; ============================================================================
; Internal: char* AppendU64Dec(char* dst, uint64_t val) -> returns new dst
; Leaf procedure (uses 32-byte local buffer on stack without calls)
; ============================================================================
AppendU64Dec PROC
    sub rsp, 30h
    mov r8, rcx                     ; dst
    mov rax, rdx                    ; val
    lea r9, [rsp+28h]               ; end of temp digits
    mov r10, r9
    mov r11d, 10

    test rax, rax
    jnz aud_loop
    dec r9
    mov byte ptr [r9], '0'
    jmp aud_copy

aud_loop:
    test rax, rax
    jz  aud_copy
    xor edx, edx
    div r11                         ; rax = q, rdx = rem
    add dl, '0'
    dec r9
    mov byte ptr [r9], dl
    jmp aud_loop

aud_copy:
    cmp r9, r10
    jae aud_done
    mov al, byte ptr [r9]
    mov byte ptr [r8], al
    inc r9
    inc r8
    jmp aud_copy

aud_done:
    mov rax, r8
    add rsp, 30h
    ret
AppendU64Dec ENDP

; ============================================================================
; int FabricDiagWriteReceiptW(const wchar_t* path_w, const void* metrics_128b)
; Returns FABRIC_STATUS_OK (0) or error code.
; Entry RSP = 8 mod 16. 5 pushes (40B) + 50h (80B) = 120B -> RSP = 0 mod 16.
; ============================================================================
FabricDiagWriteReceiptW PROC FRAME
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
    sub rsp, 50h
    .allocstack 50h
    .endprolog

    test rcx, rcx
    jz  fdwr_err_invalid
    test rdx, rdx
    jz  fdwr_err_invalid

    mov r12, rcx                    ; path_w
    mov r13, rdx                    ; metrics_128b

    ; Allocate 4 KiB output buffer
    xor ecx, ecx
    mov edx, 4096
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fdwr_err_oom
    mov rsi, rax                    ; buf_base
    mov rdi, rax                    ; cursor

    mov rcx, rdi
    lea rdx, [szOpenBrace]
    call AppendCStr
    mov rdi, rax

    xor ebx, ebx                    ; field index 0..15
fdwr_loop:
    cmp ebx, DIAG_FIELD_COUNT
    jae fdwr_end_json

    lea r8, [g_DiagKeys]
    mov rdx, qword ptr [r8 + rbx*8]
    mov rcx, rdi
    call AppendCStr
    mov rdi, rax

    mov rdx, qword ptr [r13 + rbx*8]
    mov rcx, rdi
    call AppendU64Dec
    mov rdi, rax

    inc ebx
    cmp ebx, DIAG_FIELD_COUNT
    jae fdwr_last_nl
    lea rdx, [szCommaNl]
    jmp fdwr_app_sep
fdwr_last_nl:
    lea rdx, [szNl]
fdwr_app_sep:
    mov rcx, rdi
    call AppendCStr
    mov rdi, rax
    jmp fdwr_loop

fdwr_end_json:
    mov rcx, rdi
    lea rdx, [szCloseBrace]
    call AppendCStr
    mov rdi, rax
    sub rdi, rsi                    ; total bytes in rdi

    ; Write file
    mov rcx, r12
    mov edx, GENERIC_WRITE
    xor r8d, r8d
    xor r9d, r9d
    mov dword ptr [rsp+20h], CREATE_ALWAYS
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je  fdwr_free_err_io
    mov rbx, rax

    mov dword ptr [rsp+38h], 0
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, edi
    lea r9, [rsp+38h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
    test eax, eax
    jz  fdwr_close_err_io
    cmp dword ptr [rsp+38h], edi
    jne fdwr_close_err_io

    mov rcx, rbx
    call FlushFileBuffers
    test eax, eax
    jz  fdwr_close_err_io

    mov rcx, rbx
    call CloseHandle

    mov rcx, rsi
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree

    mov eax, FABRIC_STATUS_OK
    jmp fdwr_ret

fdwr_close_err_io:
    mov rcx, rbx
    call CloseHandle
fdwr_free_err_io:
    mov rcx, rsi
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, FABRIC_STATUS_ERR_IO
    jmp fdwr_ret

fdwr_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    jmp fdwr_ret
fdwr_err_oom:
    mov eax, FABRIC_STATUS_ERR_OOM
fdwr_ret:
    add rsp, 50h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricDiagWriteReceiptW ENDP

END
