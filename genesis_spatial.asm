; ==============================================================================
; genesis_spatial.asm — Spatial Constraint Solver
; Solves scene-graph relationships into final object positions.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_SPATIAL_INC
GENESIS_SPATIAL_INC EQU 1

.CODE

; ------------------------------------------------------------------------------
; Genesis_SpatialSolve
;   RCX = pCtx
;   For each SCENE_REL, position subject relative to object per predicate.
;   Writes solved X/Y into scene[i].x_pos / y_pos.
; ------------------------------------------------------------------------------
PUBLIC Genesis_SpatialSolve
Genesis_SpatialSolve PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, [rbx + CR_off_pRels]
    mov     ecx, [rbx + CR_off_rel_count]
    test    rsi, rsi
    jz      ss_ok             ; no relationships -> nothing to solve
    test    ecx, ecx
    jz      ss_ok

    xor     r10d, r10d
ss_loop:
    cmp     r10d, ecx
    jae     ss_ok
    mov     rax, r10
    imul    rax, SIZEOF SCENE_REL
    add     rax, rsi
    mov     rdi, rax          ; &rel[i]

    mov     edx, [rdi + SR_off_predicate]
    mov     r8d, [rdi + SR_off_subject_id]
    mov     r9d, [rdi + SR_off_object_id]

    ; Resolve subject & object scene pointers
    mov     rcx, rbx
    mov     rdx, r8
    call    Genesis_SceneIndexPtr   ; RAX = &scene[subject]
    test    rax, rax
    jz      ss_next
    mov     r12, rax                ; subject ptr
    mov     rcx, rbx
    mov     rdx, r9
    call    Genesis_SceneIndexPtr   ; RAX = &scene[object]
    test    rax, rax
    jz      ss_next
    mov     r13, rax                ; object ptr

    cmp     edx, REL_RIDES
    je      ss_rides
    cmp     edx, REL_DRIVES
    je      ss_drives
    cmp     edx, REL_NEAR
    je      ss_near
    jmp     ss_next

ss_rides:
    ; Subject sits on object: subject center = object cenX + (0, -object_scale*40)
    ; For flamingo on bicycle: flamingo body at bicycle seat area
    mov     eax, [r13 + SO_off_cenX]
    mov     [r12 + SO_off_x_pos], eax
    mov     eax, [r13 + SO_off_cenY]
    sub     eax, 40                 ; above object center
    mov     [r12 + SO_off_y_pos], eax
    jmp     ss_next

ss_drives:
    ; Subject operates object: subject center = object cenX + offset
    mov     eax, [r13 + SO_off_cenX]
    mov     [r12 + SO_off_x_pos], eax
    mov     eax, [r13 + SO_off_cenY]
    sub     eax, 20
    mov     [r12 + SO_off_y_pos], eax
    jmp     ss_next

ss_near:
    ; Subject adjacent to object
    mov     eax, [r13 + SO_off_cenX]
    add     eax, 30
    mov     [r12 + SO_off_x_pos], eax
    mov     eax, [r13 + SO_off_cenY]
    mov     [r12 + SO_off_y_pos], eax
    jmp     ss_next

ss_next:
    inc     r10d
    jmp     ss_loop

ss_ok:
    xor     eax, eax
    jmp     ss_ret

ss_bad:
    mov     eax, CR_ERR_ARGS
ss_ret:
    add     rsp, 20h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_SpatialSolve ENDP

; ------------------------------------------------------------------------------
; Genesis_SceneIndexPtr
;   RCX = pCtx, RDX = object index -> RAX = &scene[index] or NULL
; ------------------------------------------------------------------------------
PUBLIC Genesis_SceneIndexPtr
Genesis_SceneIndexPtr PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    mov     ecx, edx
    cmp     ecx, [rbx + CR_off_scene_count]
    jae     sip_none
    mov     rax, [rbx + CR_off_pScene]
    test    rax, rax
    jz      sip_none
    imul    rax, rcx              ; rax = index * SIZEOF(SCENE_OBJECT)? rcx is index
    ; recompute properly
    mov     rax, rcx
    imul    rax, SIZEOF SCENE_OBJECT
    add     rax, [rbx + CR_off_pScene]
    ret

sip_none:
    xor     rax, rax
    ret
Genesis_SceneIndexPtr ENDP

ENDIF ; GENESIS_SPATIAL_INC

.CODE
END