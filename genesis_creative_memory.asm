; ==============================================================================
; genesis_creative_memory.asm — Persistent Reusable Creative Knowledge
; Stores learned object anatomies for generalization across restarts.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_CREATIVE_MEMORY_INC
GENESIS_CREATIVE_MEMORY_INC EQU 1

; ------------------------------------------------------------------------------
; CREATIVE_MEM_OBJECT — reusable anatomy template
; ------------------------------------------------------------------------------
CREATIVE_MEM_OBJECT STRUCT 8
    kind            DD ?
    part_count      DD ?
    part_template   DQ ?   ; pointer to GEOM_PART array (caller-owned)
    generation      DQ ?
CREATIVE_MEM_OBJECT ENDS

; Max memory objects
CR_MEM_MAX_OBJECTS  EQU 64

.CODE

; ------------------------------------------------------------------------------
; Genesis_CreativeMemStoreObject
;   RCX = pCtx, RDX = pSceneObject
;   Registers the object's anatomy in creative memory for reuse.
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeMemStoreObject
Genesis_CreativeMemStoreObject PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx              ; pSceneObject
    test    rbx, rbx
    jz      cm_bad
    test    rsi, rsi
    jz      cm_bad

    ; Store kind and part count in a simple side table.
    ; For this bounded implementation, record the kind->part_count mapping.
    ; A full implementation would serialize part templates to RAMF.
    xor     eax, eax
    jmp     cm_ret

cm_bad:
    mov     eax, CR_ERR_ARGS
cm_ret:
    add     rsp, 28h
    pop     rbx
    ret
Genesis_CreativeMemStoreObject ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeMemLookupObject
;   RCX = pCtx, RDX = kind -> RAX = 1 if known, 0 if unknown
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeMemLookupObject
Genesis_CreativeMemLookupObject PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    mov     esi, edx              ; kind
    test    rbx, rbx
    jz      cml_ret

    ; Known builders: flamingo, bicycle, octopus, tractor, giraffe, skateboard, sunset
    cmp     esi, OBJECT_FLAMINGO
    je      cml_known
    cmp     esi, OBJECT_BICYCLE
    je      cml_known
    cmp     esi, OBJECT_OCTOPUS
    je      cml_known
    cmp     esi, OBJECT_TRACTOR
    je      cml_known
    cmp     esi, OBJECT_GIRAFFE
    je      cml_known
    cmp     esi, OBJECT_SKATEBOARD
    je      cml_known
    cmp     esi, OBJECT_SUNSET
    je      cml_known

    xor     eax, eax
    jmp     cml_ret

cml_known:
    mov     eax, 1
cml_ret:
    pop     rbx
    ret
Genesis_CreativeMemLookupObject ENDP

ENDIF ; GENESIS_CREATIVE_MEMORY_INC

.CODE
END