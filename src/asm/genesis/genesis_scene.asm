; ==============================================================================
; genesis_scene.asm — Semantic Scene Graph Management
; Scene objects (nodes) and relationships (edges) for the creative engine.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_SCENE_INC
GENESIS_SCENE_INC EQU 1

EXTERNDEF Genesis_CreativeMemStoreObject:PROC

.CODE

; ------------------------------------------------------------------------------
; Genesis_SceneAddObject
;   RCX = pCtx, RDX = kind, R8D = color, R9D = preferred slot hint
;   Returns EAX = assigned object_id (dense index) or error.
; ------------------------------------------------------------------------------
PUBLIC Genesis_SceneAddObject
Genesis_SceneAddObject PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx              ; pCtx
    mov     r10d, edx             ; kind
    mov     r11d, r8d             ; color

    mov     rsi, [rbx + CR_off_pScene]
    mov     ecx, [rbx + CR_off_scene_count]
    cmp     ecx, [rbx + CR_off_scene_cap]
    jae     so_cap
    test    rsi, rsi
    jz      so_bad

    ; object_id = current count (dense)
    mov     eax, ecx
    mov     rdi, rsi
    imul    rax, rcx              ; rax = count * SIZEOF(SCENE_OBJECT)? No—rcx is count, need SIZEOF
    ; recompute properly
    mov     rax, rcx
    imul    rax, SIZEOF SCENE_OBJECT
    add     rax, rsi              ; rsi = pScene base
    mov     rdi, rax              ; &scene[count]

    mov     [rdi + SO_off_object_id], ecx
    mov     [rdi + SO_off_kind], r10d
    mov     [rdi + SO_off_color], r11d
    mov     DWORD PTR [rdi + SO_off_stroke_color], 0
    mov     DWORD PTR [rdi + SO_off_stroke_width], 2
    mov     DWORD PTR [rdi + SO_off_cenX], 0
    mov     DWORD PTR [rdi + SO_off_cenY], 0
    mov     DWORD PTR [rdi + SO_off_sx], 10000h      ; scale 1.0 Q16.16
    mov     DWORD PTR [rdi + SO_off_sy], 10000h
    mov     DWORD PTR [rdi + SO_off_rot], 0
    mov     DWORD PTR [rdi + SO_off_parts_base], 0   ; filled by geometry builder
    mov     DWORD PTR [rdi + SO_off_parts_count], 0
    mov     DWORD PTR [rdi + SO_off_x_pos], 0
    mov     DWORD PTR [rdi + SO_off_y_pos], 0

    ; A stored color property for this object kind overrides the default.
    mov     ecx, r10d
    call    Genesis_CreativePropertyResolveColor
    jc      so_colored
    and     eax, 0FFFFFFh
    mov     [rdi + SO_off_color], eax
so_colored:
    inc     DWORD PTR [rbx + CR_off_scene_count]

    ; Register in creative memory for reuse/generalization
    mov     rcx, rbx
    mov     rdx, rdi              ; pSceneObject
    call    Genesis_CreativeMemStoreObject

    xor     eax, eax
    jmp     so_ret

so_cap:
    mov     eax, CR_ERR_CAPACITY
    jmp     so_ret
so_bad:
    mov     eax, CR_ERR_ARGS
so_ret:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_SceneAddObject ENDP

; ------------------------------------------------------------------------------
; Genesis_SceneAddRel
;   RCX = pCtx, RDX = predicate, R8D = subject_id, R9D = object_id
; ------------------------------------------------------------------------------
PUBLIC Genesis_SceneAddRel
Genesis_SceneAddRel PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx
    mov     r10, [rbx + CR_off_pRels]
    mov     ecx, [rbx + CR_off_rel_count]
    cmp     ecx, [rbx + CR_off_rel_cap]
    jae     sr_cap
    test    r10, r10
    jz      sr_bad

    mov     rax, rcx
    imul    rax, SIZEOF SCENE_REL
    add     rax, r10
    mov     r11, rax

    mov     [r11 + SR_off_subject_id], r8d
    mov     [r11 + SR_off_predicate], edx
    mov     [r11 + SR_off_object_id], r9d

    inc     DWORD PTR [rbx + CR_off_rel_count]
    xor     eax, eax
    jmp     sr_ret

sr_cap:
    mov     eax, CR_ERR_CAPACITY
    jmp     sr_ret
sr_bad:
    mov     eax, CR_ERR_ARGS
sr_ret:
    add     rsp, 20h
    pop     rbx
    ret
Genesis_SceneAddRel ENDP

; ------------------------------------------------------------------------------
; Genesis_SceneFindObject
;   RCX = pCtx, RDX = kind -> RAX = object index or -1
; ------------------------------------------------------------------------------
PUBLIC Genesis_SceneFindObject
Genesis_SceneFindObject PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     esi, edx              ; kind
    mov     rsi, [rbx + CR_off_pScene]
    mov     ecx, [rbx + CR_off_scene_count]
    test    rsi, rsi
    jz      sf_bad
    test    ecx, ecx
    jz      sf_notfound

    xor     r10d, r10d
sf_loop:
    cmp     r10d, ecx
    jae     sf_notfound
    mov     rax, r10
    imul    rax, SIZEOF SCENE_OBJECT
    add     rax, rsi
    cmp     DWORD PTR [rax + SO_off_kind], esi
    je      sf_found
    inc     r10d
    jmp     sf_loop

sf_found:
    mov     eax, r10d
    jmp     sf_ret
sf_notfound:
    mov     eax, -1
    jmp     sf_ret
sf_bad:
    mov     eax, -1
sf_ret:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
Genesis_SceneFindObject ENDP

ENDIF ; GENESIS_SCENE_INC

.CODE
END
