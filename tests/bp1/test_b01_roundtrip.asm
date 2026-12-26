; ============================================================================
; test_b01_roundtrip.asm — Acceptance Gate B01: Bit-Exact BP1 Round-Trip
; ============================================================================
; Reads E:\rawrxd-bp1-braid-out\b01_input.bin (raw f32 array),
; encodes via BOTH scalar and AVX2/dispatch paths (verifying bit-exact parity),
; decodes via BOTH scalar and AVX2/dispatch paths (verifying bit-exact parity),
; writes b01_encoded.bin, b01_decoded.bin, and b01_meta.bin (nonfinite_count,
; has_avx2, elem_count, encoded_bytes) for independent .NET comparison.
;
; Pure x64 MASM, /NODEFAULTLIB, kernel32.lib only, ml64 /W3 /WX clean.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE bp1_layout.inc

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN ReadFile:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN ExitProcess:PROC

EXTERN Bp1DetectAvx2:PROC
EXTERN Bp1EncodeGroupScalar:PROC
EXTERN Bp1DecodeGroupScalar:PROC
EXTERN Bp1EncodeBlock:PROC
EXTERN Bp1DecodeBlock:PROC

includelib kernel32.lib

PUBLIC mainCRTStartup

.data
ALIGN 2
wszInPath   WORD 'E',':','\','r','a','w','r','x','d','-','b','p','1','-','b','r','a','i','d','-','o','u','t','\','b','0','1','_','i','n','p','u','t','.','b','i','n',0
wszEncPath  WORD 'E',':','\','r','a','w','r','x','d','-','b','p','1','-','b','r','a','i','d','-','o','u','t','\','b','0','1','_','e','n','c','o','d','e','d','.','b','i','n',0
wszDecPath  WORD 'E',':','\','r','a','w','r','x','d','-','b','p','1','-','b','r','a','i','d','-','o','u','t','\','b','0','1','_','d','e','c','o','d','e','d','.','b','i','n',0
wszMetaPath WORD 'E',':','\','r','a','w','r','x','d','-','b','p','1','-','b','r','a','i','d','-','o','u','t','\','b','0','1','_','m','e','t','a','.','b','i','n',0

.code

; Helper: write entire buffer to path -> 1 ok, 0 fail
WriteWholeFile PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 40h
    .allocstack 40h
    .endprolog

    mov rsi, rdx            ; buf
    mov edi, r8d            ; len

    mov edx, GENERIC_WRITE
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp + 20h], CREATE_ALWAYS
    mov dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp + 30h], 0
    call CreateFileW
    cmp rax, -1
    je  wwf_fail
    mov rbx, rax

    mov dword ptr [rsp + 38h], 0
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, edi
    lea r9, [rsp + 38h]
    mov qword ptr [rsp + 20h], 0
    call WriteFile
    mov esi, eax

    mov rcx, rbx
    call CloseHandle

    test esi, esi
    jz  wwf_fail
    cmp dword ptr [rsp + 38h], edi
    jne wwf_fail
    mov eax, 1
    jmp wwf_ret
wwf_fail:
    xor eax, eax
wwf_ret:
    add rsp, 40h
    pop rdi
    pop rsi
    pop rbx
    ret
WriteWholeFile ENDP

; Entry point: returns 0 on PASS, nonzero on FAIL
mainCRTStartup PROC FRAME
    sub rsp, 98h
    .allocstack 98h
    .endprolog

    ; Stack locals:
    ; [rsp+40h] file_size (QWORD)
    ; [rsp+48h] bytes_read (DWORD)
    ; [rsp+50h] nonfinite_dispatch (QWORD)
    ; [rsp+58h] nonfinite_scalar (QWORD)
    ; [rsp+60h..7Fh] meta[4] QWORDs: elem_count, enc_bytes, nonfinite, has_avx2

    ; 1. Open input file
    lea rcx, [wszInPath]
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp + 20h], OPEN_EXISTING
    mov dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp + 30h], 0
    call CreateFileW
    cmp rax, -1
    je  b01_fail1
    mov rbx, rax            ; hIn

    mov rcx, rbx
    lea rdx, [rsp + 40h]
    call GetFileSizeEx
    test eax, eax
    jz  b01_fail2
    mov r12, qword ptr [rsp + 40h]  ; in_bytes
    test r12, r12
    jz  b01_fail2
    mov r13, r12
    shr r13, 2                      ; elem_count = in_bytes / 4

    ; Allocate 1 MiB scratch arena for in / enc / enc_sc / dec / dec_sc
    xor ecx, ecx
    mov edx, 100000h
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  b01_fail3
    mov r14, rax                    ; base: +0 in, +20000h enc, +40000h enc_sc, +60000h dec, +80000h dec_sc

    ; Read input
    mov dword ptr [rsp + 48h], 0
    mov rcx, rbx
    mov rdx, r14
    mov r8d, r12d
    lea r9, [rsp + 48h]
    mov qword ptr [rsp + 20h], 0
    call ReadFile
    test eax, eax
    jz  b01_fail4
    mov rcx, rbx
    call CloseHandle

    ; 2. Encode via Bp1EncodeBlock (AVX2 if supported)
    mov qword ptr [rsp + 50h], 0
    mov rcx, r14
    mov edx, r13d
    lea r8, [r14 + 20000h]
    lea r9, [rsp + 50h]
    call Bp1EncodeBlock
    mov r15d, eax                   ; encoded_bytes

    ; 3. Encode via pure scalar loop for parity check
    mov qword ptr [rsp + 58h], 0
    xor esi, esi                    ; elem offset
    lea rdi, [r14 + 40000h]         ; enc_sc dst
b01_sc_enc:
    mov eax, r13d
    sub eax, esi
    jz  b01_sc_enc_done
    cmp eax, BP1_GROUP_SIZE
    jbe b01_sc_enc_cnt
    mov eax, BP1_GROUP_SIZE
b01_sc_enc_cnt:
    lea rcx, [r14 + rsi*4]
    mov edx, eax
    mov r8, rdi
    lea r9, [rsp + 58h]
    mov ebx, eax
    call Bp1EncodeGroupScalar
    add esi, ebx
    add rdi, BP1_GROUP_BYTES
    jmp b01_sc_enc
b01_sc_enc_done:

    ; Compare nonfinite counts
    mov rax, qword ptr [rsp + 50h]
    cmp rax, qword ptr [rsp + 58h]
    jne b01_fail5

    ; Byte-compare enc vs enc_sc
    lea rsi, [r14 + 20000h]
    lea rdi, [r14 + 40000h]
    mov ecx, r15d
    repe cmpsb
    jne b01_fail6

    ; 4. Decode via Bp1DecodeBlock (AVX2 if supported)
    lea rcx, [r14 + 20000h]
    mov edx, r13d
    lea r8, [r14 + 60000h]
    call Bp1DecodeBlock
    cmp eax, r13d
    jne b01_fail7

    ; 5. Decode via pure scalar loop for parity check
    xor esi, esi
    lea rdi, [r14 + 20000h]
b01_sc_dec:
    mov eax, r13d
    sub eax, esi
    jz  b01_sc_dec_done
    cmp eax, BP1_GROUP_SIZE
    jbe b01_sc_dec_cnt
    mov eax, BP1_GROUP_SIZE
b01_sc_dec_cnt:
    mov rcx, rdi
    mov edx, eax
    lea r8, [r14 + 80000h + rsi*4]
    mov ebx, eax
    call Bp1DecodeGroupScalar
    add esi, ebx
    add rdi, BP1_GROUP_BYTES
    jmp b01_sc_dec
b01_sc_dec_done:

    ; Byte-compare dec vs dec_sc
    lea rsi, [r14 + 60000h]
    lea rdi, [r14 + 80000h]
    mov ecx, r12d
    repe cmpsb
    jne b01_fail8

    ; 6. Write outputs
    lea rcx, [wszEncPath]
    lea rdx, [r14 + 20000h]
    mov r8d, r15d
    call WriteWholeFile
    test eax, eax
    jz  b01_fail9

    lea rcx, [wszDecPath]
    lea rdx, [r14 + 60000h]
    mov r8d, r12d
    call WriteWholeFile
    test eax, eax
    jz  b01_fail9

    call Bp1DetectAvx2
    mov qword ptr [rsp + 60h], r13
    mov qword ptr [rsp + 68h], r15
    mov rcx, qword ptr [rsp + 50h]
    mov qword ptr [rsp + 70h], rcx
    mov qword ptr [rsp + 78h], rax

    lea rcx, [wszMetaPath]
    lea rdx, [rsp + 60h]
    mov r8d, 32
    call WriteWholeFile
    test eax, eax
    jz  b01_fail9

    xor ecx, ecx
    call ExitProcess

b01_fail1: mov ecx, 11
    call ExitProcess
b01_fail2: mov ecx, 12
    call ExitProcess
b01_fail3: mov ecx, 13
    call ExitProcess
b01_fail4: mov ecx, 14
    call ExitProcess
b01_fail5: mov ecx, 15
    call ExitProcess
b01_fail6: mov ecx, 16
    call ExitProcess
b01_fail7: mov ecx, 17
    call ExitProcess
b01_fail8: mov ecx, 18
    call ExitProcess
b01_fail9: mov ecx, 19
    call ExitProcess
mainCRTStartup ENDP

END
