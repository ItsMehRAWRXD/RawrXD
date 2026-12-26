; ============================================================================
; greed_duplicates.asm -- Duplicate detection and shard grouping
; GD03: SHA-256 digest comparison, duplicate grouping, shard grouping
; Windows x64 MASM, zero CRT
; Repaired in place (2026-12-26): real linked-list pairwise duplicate marking
; and UTF-16 base-prefix shard grouping.
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_inventory.inc

EXTERN gi_parse_shard_index:PROC

PUBLIC gi_digest_equal
PUBLIC gi_group_duplicates
PUBLIC gi_group_shards

.code

; ============================================================================
; gi_digest_equal -- constant-time compare of two 32-byte SHA-256 digests
; RCX = first 32-byte digest, RDX = second 32-byte digest
; RAX = 1 if equal, 0 if not
; ============================================================================
gi_digest_equal PROC
    test    rcx, rcx
    jz      gde_fail
    test    rdx, rdx
    jz      gde_fail

    mov     rax, [rcx]
    xor     rax, [rdx]
    mov     r8, [rcx+8]
    xor     r8, [rdx+8]
    or      rax, r8
    mov     r8, [rcx+16]
    xor     r8, [rdx+16]
    or      rax, r8
    mov     r8, [rcx+24]
    xor     r8, [rdx+24]
    or      rax, r8

    test    rax, rax
    setz    al
    movzx   eax, al
    ret

gde_fail:
    xor     eax, eax
    ret
gi_digest_equal ENDP

; ============================================================================
; gi_group_duplicates -- pairwise SHA-256 + FileBytes duplicate marking
; RCX = GI_INVENTORY*
; RAX = GI_OK (1) or GI_INVALID (2)
; ============================================================================
gi_group_duplicates PROC FRAME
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
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      gd_fail

    mov     rbx, rcx                            ; rbx = inventory
    xor     r12, r12                            ; r12 = DuplicateBytes
    xor     r13, r13                            ; r13 = UniqueBytes

    ; Clear prior duplicate flags
    mov     rsi, [rbx].GI_INVENTORY.Head
gd_clear_loop:
    test    rsi, rsi
    jz      gd_pair_start
    and     qword ptr [rsi].GI_MODEL_ENTRY.Flags, NOT GI_FLAG_DUPLICATE
    mov     qword ptr [rsi].GI_MODEL_ENTRY.DuplicateOf, 0
    mov     rsi, [rsi].GI_MODEL_ENTRY.Next
    jmp     gd_clear_loop

gd_pair_start:
    mov     rsi, [rbx].GI_INVENTORY.Head
gd_outer:
    test    rsi, rsi
    jz      gd_tally
    test    qword ptr [rsi].GI_MODEL_ENTRY.Flags, GI_FLAG_DUPLICATE
    jnz     gd_outer_next
    test    qword ptr [rsi].GI_MODEL_ENTRY.Flags, GI_FLAG_HASHED
    jz      gd_outer_next

    mov     rdi, [rsi].GI_MODEL_ENTRY.Next
gd_inner:
    test    rdi, rdi
    jz      gd_outer_next
    test    qword ptr [rdi].GI_MODEL_ENTRY.Flags, GI_FLAG_DUPLICATE
    jnz     gd_inner_next
    test    qword ptr [rdi].GI_MODEL_ENTRY.Flags, GI_FLAG_HASHED
    jz      gd_inner_next

    mov     rax, [rsi].GI_MODEL_ENTRY.FileBytes
    cmp     rax, [rdi].GI_MODEL_ENTRY.FileBytes
    jne     gd_inner_next

    lea     rcx, [rsi].GI_MODEL_ENTRY.Sha256
    lea     rdx, [rdi].GI_MODEL_ENTRY.Sha256
    call    gi_digest_equal
    test    eax, eax
    jz      gd_inner_next

    or      qword ptr [rdi].GI_MODEL_ENTRY.Flags, GI_FLAG_DUPLICATE
    mov     rax, [rsi].GI_MODEL_ENTRY.EntryId
    mov     [rdi].GI_MODEL_ENTRY.DuplicateOf, rax

gd_inner_next:
    mov     rdi, [rdi].GI_MODEL_ENTRY.Next
    jmp     gd_inner

gd_outer_next:
    mov     rsi, [rsi].GI_MODEL_ENTRY.Next
    jmp     gd_outer

gd_tally:
    mov     rsi, [rbx].GI_INVENTORY.Head
gd_tally_loop:
    test    rsi, rsi
    jz      gd_store
    mov     rax, [rsi].GI_MODEL_ENTRY.FileBytes
    test    qword ptr [rsi].GI_MODEL_ENTRY.Flags, GI_FLAG_DUPLICATE
    jnz     gd_add_dup
    add     r13, rax
    jmp     gd_tally_next
gd_add_dup:
    add     r12, rax
gd_tally_next:
    mov     rsi, [rsi].GI_MODEL_ENTRY.Next
    jmp     gd_tally_loop

gd_store:
    mov     [rbx].GI_INVENTORY.DuplicateBytes, r12
    mov     [rbx].GI_INVENTORY.UniqueBytes, r13
    mov     eax, GI_OK
    jmp     gd_done

gd_fail:
    mov     eax, GI_INVALID

gd_done:
    add     rsp, 32
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gi_group_duplicates ENDP

; ============================================================================
; Internal helper: find UTF-16 base prefix length (chars before "-NNNN-of-MMMM"
; or "_sN_"). RCX = UTF-16 path -> RAX = prefix char count.
; ============================================================================
gi_find_base_prefix_len PROC
    test    rcx, rcx
    jz      fbp_zero
    mov     r8, rcx
fbp_scan:
    movzx   eax, word ptr [r8]
    test    eax, eax
    jz      fbp_end
    cmp     eax, '-'
    jne     fbp_chk_exp
    ; Check if followed by digits + "-of-"
    lea     r9, [r8 + 2]
    xor     r10d, r10d
fbp_d1:
    movzx   eax, word ptr [r9]
    cmp     eax, '0'
    jb      fbp_d1_end
    cmp     eax, '9'
    ja      fbp_d1_end
    inc     r10d
    add     r9, 2
    jmp     fbp_d1
fbp_d1_end:
    test    r10d, r10d
    jz      fbp_next
    cmp     word ptr [r9], '-'
    jne     fbp_next
    movzx   eax, word ptr [r9 + 2]
    or      eax, 20h
    cmp     eax, 'o'
    jne     fbp_next
    movzx   eax, word ptr [r9 + 4]
    or      eax, 20h
    cmp     eax, 'f'
    jne     fbp_next
    cmp     word ptr [r9 + 6], '-'
    jne     fbp_next
    jmp     fbp_end

fbp_chk_exp:
    cmp     eax, '_'
    jne     fbp_next
    movzx   eax, word ptr [r8 + 2]
    or      eax, 20h
    cmp     eax, 's'
    jne     fbp_next
    movzx   eax, word ptr [r8 + 4]
    cmp     eax, '0'
    jb      fbp_next
    cmp     eax, '9'
    ja      fbp_next
    jmp     fbp_end

fbp_next:
    add     r8, 2
    jmp     fbp_scan

fbp_end:
    sub     r8, rcx
    shr     r8, 1
    mov     rax, r8
    ret
fbp_zero:
    xor     eax, eax
    ret
gi_find_base_prefix_len ENDP

; ============================================================================
; Internal helper: compare two UTF-16 prefixes of length R8 chars.
; RCX = s1, RDX = s2, R8 = char count -> RAX = 1 if equal, 0 otherwise
; ============================================================================
gi_utf16_prefix_eq PROC
    xor     r9, r9
upe_loop:
    cmp     r9, r8
    jae     upe_eq
    movzx   eax, word ptr [rcx + r9*2]
    movzx   r10d, word ptr [rdx + r9*2]
    cmp     eax, r10d
    jne     upe_ne
    inc     r9
    jmp     upe_loop
upe_eq:
    mov     eax, 1
    ret
upe_ne:
    xor     eax, eax
    ret
gi_utf16_prefix_eq ENDP

; ============================================================================
; gi_group_shards -- parse shard filenames and assign ShardGroupId by base name
; RCX = GI_INVENTORY*
; RAX = GI_OK (1) or GI_INVALID (2)
; ============================================================================
gi_group_shards PROC FRAME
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
    sub     rsp, 40h
    .allocstack 40h
    .endprolog

    test    rcx, rcx
    jz      gs_fail

    mov     rbx, rcx                            ; rbx = inventory
    xor     r12, r12                            ; r12 = next ShardGroupId (0 -> 1..)

    ; Pass 1: parse each entry's PathAddress and clear ShardGroupId
    mov     rsi, [rbx].GI_INVENTORY.Head
gs_parse_loop:
    test    rsi, rsi
    jz      gs_group_start
    and     qword ptr [rsi].GI_MODEL_ENTRY.Flags, NOT GI_FLAG_SHARDED
    mov     qword ptr [rsi].GI_MODEL_ENTRY.ShardGroupId, 0
    mov     qword ptr [rsi].GI_MODEL_ENTRY.ShardIndex, 0
    mov     qword ptr [rsi].GI_MODEL_ENTRY.ShardCount, 0

    mov     rcx, [rsi].GI_MODEL_ENTRY.PathAddress
    test    rcx, rcx
    jz      gs_parse_next
    lea     rdx, [rsp + 20h]                    ; out_index
    lea     r8, [rsp + 28h]                     ; out_total
    call    gi_parse_shard_index
    test    eax, eax
    jz      gs_parse_next

    or      qword ptr [rsi].GI_MODEL_ENTRY.Flags, GI_FLAG_SHARDED
    mov     rax, [rsp + 20h]
    mov     [rsi].GI_MODEL_ENTRY.ShardIndex, rax
    mov     rax, [rsp + 28h]
    mov     [rsi].GI_MODEL_ENTRY.ShardCount, rax

gs_parse_next:
    mov     rsi, [rsi].GI_MODEL_ENTRY.Next
    jmp     gs_parse_loop

    ; Pass 2: group sharded entries sharing identical UTF-16 base prefix & ShardCount
gs_group_start:
    mov     rsi, [rbx].GI_INVENTORY.Head
gs_outer:
    test    rsi, rsi
    jz      gs_store
    test    qword ptr [rsi].GI_MODEL_ENTRY.Flags, GI_FLAG_SHARDED
    jz      gs_outer_next
    cmp     qword ptr [rsi].GI_MODEL_ENTRY.ShardGroupId, 0
    jne     gs_outer_next

    inc     r12
    mov     [rsi].GI_MODEL_ENTRY.ShardGroupId, r12

    mov     rcx, [rsi].GI_MODEL_ENTRY.PathAddress
    call    gi_find_base_prefix_len
    mov     r13, rax                            ; r13 = base prefix len of rsi
    mov     r14, [rsi].GI_MODEL_ENTRY.ShardCount

    mov     rdi, [rsi].GI_MODEL_ENTRY.Next
gs_inner:
    test    rdi, rdi
    jz      gs_outer_next
    test    qword ptr [rdi].GI_MODEL_ENTRY.Flags, GI_FLAG_SHARDED
    jz      gs_inner_next
    cmp     qword ptr [rdi].GI_MODEL_ENTRY.ShardGroupId, 0
    jne     gs_inner_next
    cmp     [rdi].GI_MODEL_ENTRY.ShardCount, r14
    jne     gs_inner_next

    mov     rcx, [rdi].GI_MODEL_ENTRY.PathAddress
    call    gi_find_base_prefix_len
    cmp     rax, r13
    jne     gs_inner_next

    mov     rcx, [rsi].GI_MODEL_ENTRY.PathAddress
    mov     rdx, [rdi].GI_MODEL_ENTRY.PathAddress
    mov     r8, r13
    call    gi_utf16_prefix_eq
    test    eax, eax
    jz      gs_inner_next

    mov     [rdi].GI_MODEL_ENTRY.ShardGroupId, r12

gs_inner_next:
    mov     rdi, [rdi].GI_MODEL_ENTRY.Next
    jmp     gs_inner

gs_outer_next:
    mov     rsi, [rsi].GI_MODEL_ENTRY.Next
    jmp     gs_outer

gs_store:
    mov     [rbx].GI_INVENTORY.ShardGroupCount, r12
    mov     eax, GI_OK
    jmp     gs_done

gs_fail:
    mov     eax, GI_INVALID

gs_done:
    add     rsp, 40h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gi_group_shards ENDP

END
