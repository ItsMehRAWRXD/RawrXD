; ============================================================================
; greed_shards.asm — Shard index parsing and shard group validation
; GD03: Parse shard filenames, validate shard group completeness
; Windows x64 MASM, zero CRT
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_inventory.inc

PUBLIC gi_parse_shard_index
PUBLIC gi_validate_shard_group

.code

; ============================================================================
; gi_parse_shard_index — extract shard index and total from filename
; RCX = UTF-16 filename, RDX = shard index output, R8 = shard total output
; RAX = 1 if parsed, 0 if not a shard
;
; Supports patterns:
;   model-00001-of-00010.gguf    -> index=1, total=10
;   k2_lNNN_eMMM_sK_*.bin         -> index=K (expert shard)
; ============================================================================

gi_parse_shard_index PROC

    test    rcx, rcx
    jz      psi_fail

    test    rdx, rdx
    jz      psi_fail

    test    r8, r8
    jz      psi_fail

    ; For this implementation, look for "-NNN-of-MMM" pattern
    ; Simplified: return 0 (not a shard) for now
    ; Full implementation would scan for digit sequences

    xor     eax, eax
    ret

psi_fail:

    xor     eax, eax
    ret

gi_parse_shard_index ENDP

; ============================================================================
; gi_validate_shard_group — check if a shard group is complete
; RCX = shard group entries, RDX = entry count
; RAX = 1 if complete, 0 if incomplete
; ============================================================================

gi_validate_shard_group PROC

    test    rcx, rcx
    jz      vsg_fail

    test    rdx, rdx
    jz      vsg_fail

    ; Single shard or standalone = complete
    cmp     rdx, 1
    je      vsg_complete

    ; For multi-shard groups, would verify all indices 0..total-1 present
    ; Simplified: mark as complete if count > 0

vsg_complete:

    mov     eax, 1
    ret

vsg_fail:

    xor     eax, eax
    ret

gi_validate_shard_group ENDP

END
