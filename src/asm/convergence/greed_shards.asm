; ============================================================================
; greed_shards.asm -- Shard index parsing and shard group validation
; GD03: Parse shard filenames, validate shard group completeness
; Windows x64 MASM, zero CRT
; Repaired in place (2026-12-26): real UTF-16 "-NNNNN-of-MMMMM" and "_sK_"
; parser and full 1..N completeness + uniqueness validator.
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_inventory.inc

PUBLIC gi_parse_shard_index
PUBLIC gi_validate_shard_group

.code

; ============================================================================
; gi_parse_shard_index -- extract shard index and total from UTF-16 filename
; RCX = UTF-16 filename (NUL-terminated)
; RDX = QWORD* shard index output
; R8  = QWORD* shard total output
; RAX = 1 if parsed, 0 if not a shard
;
; Supported patterns:
;   1) "*-NNNNN-of-MMMMM*" (case-insensitive "-of-"), 1 <= index <= total
;      e.g. Kimi-K2-Instruct-0905-Q4_K_M-00001-of-00013.gguf -> (1, 13)
;   2) "*_sK_*" (expert shard, e.g. k2_l56_e368_s2_foo.bin) -> (K, 0)
; ============================================================================
gi_parse_shard_index PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    .endprolog

    test    rcx, rcx
    jz      psi_fail
    test    rdx, rdx
    jz      psi_fail
    test    r8, r8
    jz      psi_fail

    mov     rsi, rcx            ; rsi = UTF-16 filename
    mov     r14, rdx            ; r14 = out_index
    mov     r15, r8             ; r15 = out_total

    ; --- Pass 1: scan for "-<digits>-of-<digits>" (case-insensitive) ---
    mov     rdi, rsi
psi_scan_dash:
    movzx   eax, word ptr [rdi]
    test    eax, eax
    jz      psi_try_expert
    cmp     eax, '-'
    jne     psi_next_dash

    ; Parse first digit run right after '-'
    lea     rbx, [rdi + 2]
    xor     r12, r12            ; r12 = index accum
    xor     ecx, ecx            ; ecx = digit count
psi_d1_loop:
    movzx   eax, word ptr [rbx]
    cmp     eax, '0'
    jb      psi_d1_done
    cmp     eax, '9'
    ja      psi_d1_done
    sub     eax, '0'
    imul    r12, r12, 10
    add     r12, rax
    inc     ecx
    add     rbx, 2
    cmp     ecx, 9
    jbe     psi_d1_loop
    jmp     psi_next_dash
psi_d1_done:
    test    ecx, ecx
    jz      psi_next_dash

    ; Expect "-of-" (case-insensitive)
    cmp     word ptr [rbx], '-'
    jne     psi_next_dash
    movzx   eax, word ptr [rbx + 2]
    or      eax, 20h
    cmp     eax, 'o'
    jne     psi_next_dash
    movzx   eax, word ptr [rbx + 4]
    or      eax, 20h
    cmp     eax, 'f'
    jne     psi_next_dash
    cmp     word ptr [rbx + 6], '-'
    jne     psi_next_dash

    ; Parse second digit run
    add     rbx, 8
    xor     r13, r13            ; r13 = total accum
    xor     ecx, ecx
psi_d2_loop:
    movzx   eax, word ptr [rbx]
    cmp     eax, '0'
    jb      psi_d2_done
    cmp     eax, '9'
    ja      psi_d2_done
    sub     eax, '0'
    imul    r13, r13, 10
    add     r13, rax
    inc     ecx
    add     rbx, 2
    cmp     ecx, 9
    jbe     psi_d2_loop
    jmp     psi_next_dash
psi_d2_done:
    test    ecx, ecx
    jz      psi_next_dash

    ; Validate 1 <= index <= total
    test    r13, r13
    jz      psi_next_dash
    test    r12, r12
    jz      psi_next_dash
    cmp     r12, r13
    ja      psi_next_dash

    mov     qword ptr [r14], r12
    mov     qword ptr [r15], r13
    mov     eax, 1
    jmp     psi_exit

psi_next_dash:
    add     rdi, 2
    jmp     psi_scan_dash

    ; --- Pass 2: scan for "_s<digits>_" expert shard pattern ---
psi_try_expert:
    mov     rdi, rsi
psi_scan_exp:
    movzx   eax, word ptr [rdi]
    test    eax, eax
    jz      psi_fail
    cmp     eax, '_'
    jne     psi_next_exp
    movzx   eax, word ptr [rdi + 2]
    or      eax, 20h
    cmp     eax, 's'
    jne     psi_next_exp

    lea     rbx, [rdi + 4]
    xor     r12, r12
    xor     ecx, ecx
psi_e_loop:
    movzx   eax, word ptr [rbx]
    cmp     eax, '0'
    jb      psi_e_done
    cmp     eax, '9'
    ja      psi_e_done
    sub     eax, '0'
    imul    r12, r12, 10
    add     r12, rax
    inc     ecx
    add     rbx, 2
    cmp     ecx, 9
    jbe     psi_e_loop
    jmp     psi_next_exp
psi_e_done:
    test    ecx, ecx
    jz      psi_next_exp
    ; Must end at '_' or '.' or NUL
    movzx   eax, word ptr [rbx]
    cmp     eax, '_'
    je      psi_e_ok
    cmp     eax, '.'
    je      psi_e_ok
    test    eax, eax
    jnz     psi_next_exp
psi_e_ok:
    mov     qword ptr [r14], r12
    mov     qword ptr [r15], 0
    mov     eax, 1
    jmp     psi_exit

psi_next_exp:
    add     rdi, 2
    jmp     psi_scan_exp

psi_fail:
    xor     eax, eax
psi_exit:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gi_parse_shard_index ENDP

; ============================================================================
; gi_validate_shard_group -- verify shard group completeness & uniqueness
; RCX = GI_MODEL_ENTRY* array
; RDX = entry count
; RAX = 1 if complete (all indices 1..total present exactly once, no gaps),
;       0 if invalid or incomplete
; ============================================================================
gi_validate_shard_group PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    .endprolog

    test    rcx, rcx
    jz      vsg_fail
    test    rdx, rdx
    jz      vsg_fail

    mov     rsi, rcx                    ; rsi = entries base
    mov     r12, rdx                    ; r12 = entry count

    ; Standalone single entry (ShardCount == 0 or 1 with ShardIndex <= 1)
    cmp     r12, 1
    jne     vsg_multi
    mov     rax, [rsi].GI_MODEL_ENTRY.ShardCount
    test    rax, rax
    jz      vsg_complete
    cmp     rax, 1
    jne     vsg_fail
    mov     rax, [rsi].GI_MODEL_ENTRY.ShardIndex
    cmp     rax, 1
    ja      vsg_fail
    jmp     vsg_complete

vsg_multi:
    ; Expected total must equal entry count
    mov     r13, [rsi].GI_MODEL_ENTRY.ShardCount
    cmp     r13, r12
    jne     vsg_fail

    ; Verify every entry declares ShardCount == r13
    xor     rbx, rbx
    mov     rdi, rsi
vsg_chk_tot:
    cmp     [rdi].GI_MODEL_ENTRY.ShardCount, r13
    jne     vsg_fail
    add     rdi, SIZEOF GI_MODEL_ENTRY
    inc     rbx
    cmp     rbx, r12
    jb      vsg_chk_tot

    ; For each expected shard index k = 1 .. r13, verify exactly 1 occurrence
    mov     rbx, 1
vsg_outer:
    xor     ecx, ecx                    ; match count for k
    xor     r8, r8                      ; entry idx
    mov     rdi, rsi
vsg_inner:
    cmp     [rdi].GI_MODEL_ENTRY.ShardIndex, rbx
    jne     vsg_inner_next
    inc     ecx
vsg_inner_next:
    add     rdi, SIZEOF GI_MODEL_ENTRY
    inc     r8
    cmp     r8, r12
    jb      vsg_inner

    cmp     ecx, 1
    jne     vsg_fail

    inc     rbx
    cmp     rbx, r13
    jbe     vsg_outer

vsg_complete:
    mov     eax, 1
    jmp     vsg_exit

vsg_fail:
    xor     eax, eax
vsg_exit:
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gi_validate_shard_group ENDP

END
