; ==============================================================================
; genesis_spatial.asm — Spatial Constraint Solver
; Places scene objects on the canvas and applies scene relationships.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

.CODE

; Genesis_SpatialSolve: RCX = pCtx -> EAX = status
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
    mov     eax, CR_ERR_ARGS
    test    rbx, rbx
    jz      ss_ret
    mov     rsi, [rbx + CR_off_pScene]
    test    rsi, rsi
    jz      ss_ret
    mov     ecx, [rbx + CR_off_scene_count]
    test    ecx, ecx
    jz      ss_ok

    ; Spread objects evenly across the 800x600 canvas.
    mov     eax, 800
    xor     edx, edx
    lea     r8d, [rcx + 1]
    div     r8d
    mov     r9d, eax
    xor     r10d, r10d
ss_place:
    cmp     r10d, ecx
    jae     ss_rels
    imul    rdi, r10, SIZEOF SCENE_OBJECT
    add     rdi, rsi
    inc     r10d
    mov     eax, r9d
    imul    eax, r10d
    mov     [rdi + SO_off_cenX], eax
    mov     [rdi + SO_off_x_pos], eax
    mov     DWORD PTR [rdi + SO_off_cenY], 360
    mov     DWORD PTR [rdi + SO_off_y_pos], 360
    jmp     ss_place

ss_rels:
    mov     rsi, [rbx + CR_off_pRels]
    test    rsi, rsi
    jz      ss_ok
    xor     edi, edi
ss_loop:
    cmp     edi, [rbx + CR_off_rel_count]
    jae     ss_ok
    mov     rcx, rbx
    mov     edx, [rsi + SR_off_subject_id]
    call    Genesis_SceneIndexPtr
    test    rax, rax
    jz      ss_next
    mov     r12, rax
    mov     rcx, rbx
    mov     edx, [rsi + SR_off_object_id]
    call    Genesis_SceneIndexPtr
    test    rax, rax
    jz      ss_next
    mov     r13, rax
    mov     eax, [rsi + SR_off_predicate]
    mov     ecx, 0
    mov     edx, -60
    cmp     eax, REL_RIDES
    je      ss_apply
    mov     edx, -30
    cmp     eax, REL_DRIVES
    je      ss_apply
    mov     ecx, 120
    xor     edx, edx
    cmp     eax, REL_NEAR
    jne     ss_next
ss_apply:
    add     ecx, [r13 + SO_off_x_pos]
    add     edx, [r13 + SO_off_y_pos]
    mov     [r12 + SO_off_x_pos], ecx
    mov     [r12 + SO_off_y_pos], edx
ss_next:
    add     rsi, SIZEOF SCENE_REL
    inc     edi
    jmp     ss_loop

ss_ok:
    xor     eax, eax
ss_ret:
    add     rsp, 20h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_SpatialSolve ENDP

; Genesis_SceneIndexPtr: RCX = pCtx, EDX = index -> RAX = SCENE_OBJECT* or NULL
PUBLIC Genesis_SceneIndexPtr
Genesis_SceneIndexPtr PROC
    xor     eax, eax
    test    rcx, rcx
    jz      sip_ret
    cmp     edx, [rcx + CR_off_scene_count]
    jae     sip_ret
    mov     r8, [rcx + CR_off_pScene]
    test    r8, r8
    jz      sip_ret
    mov     edx, edx
    imul    rax, rdx, SIZEOF SCENE_OBJECT
    add     rax, r8
sip_ret:
    ret
Genesis_SceneIndexPtr ENDP

END
