; ==============================================================================
; genesis_visual_verify.asm — Anatomy & Constraint Verification
; Independently verifies that synthesized objects meet anatomical requirements.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_VISUAL_VERIFY_INC
GENESIS_VISUAL_VERIFY_INC EQU 1

.CODE

; ------------------------------------------------------------------------------
; Genesis_VerifyAnatomy
;   RCX = pCtx
;   Checks each scene object has required parts per its kind.
;   Returns CR_OK or CR_ERR_VERIFY.
; ------------------------------------------------------------------------------
PUBLIC Genesis_VerifyAnatomy
Genesis_VerifyAnatomy PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    test    rbx, rbx
    jz      vv_bad
    mov     rsi, [rbx + CR_off_pScene]
    mov     r11d, [rbx + CR_off_scene_count]
    test    rsi, rsi
    jz      vv_bad
    test    r11d, r11d
    jz      vv_ok

    xor     r10d, r10d
vv_loop:
    cmp     r10d, r11d
    jae     vv_ok
    mov     rax, r10
    imul    rax, SIZEOF SCENE_OBJECT
    add     rax, rsi
    mov     r9, rax

    mov     eax, [r9 + SO_off_kind]
    cmp     eax, OBJECT_FLAMINGO
    je      vv_check_flamingo
    cmp     eax, OBJECT_BICYCLE
    je      vv_check_bicycle
    cmp     eax, OBJECT_OCTOPUS
    je      vv_check_octopus
    cmp     eax, OBJECT_TRACTOR
    je      vv_check_tractor
    cmp     eax, OBJECT_GIRAFFE
    je      vv_check_giraffe
    cmp     eax, OBJECT_SKATEBOARD
    je      vv_check_skateboard
    cmp     eax, OBJECT_SUNSET
    je      vv_check_sunset
    jmp     vv_next

vv_check_flamingo:
    ; Must have: body(ellipse), neck(path), head(circle), beak(path), 2 legs(lines), 2 feet(ellipses)
    mov     ecx, [r9 + SO_off_parts_count]
    cmp     ecx, 12
    jb      vv_fail
    jmp     vv_next

vv_check_bicycle:
    ; Must have: 2 wheels(circles), frame(path), crank(circle) = at least 5 parts
    mov     ecx, [r9 + SO_off_parts_count]
    cmp     ecx, 5
    jb      vv_fail
    jmp     vv_next

vv_check_octopus:
    mov     ecx, [r9 + SO_off_parts_count]
    cmp     ecx, 1
    jb      vv_fail
    jmp     vv_next

vv_check_tractor:
    mov     ecx, [r9 + SO_off_parts_count]
    cmp     ecx, 1
    jb      vv_fail
    jmp     vv_next

vv_check_giraffe:
    mov     ecx, [r9 + SO_off_parts_count]
    cmp     ecx, 1
    jb      vv_fail
    jmp     vv_next

vv_check_skateboard:
    mov     ecx, [r9 + SO_off_parts_count]
    cmp     ecx, 1
    jb      vv_fail
    jmp     vv_next

vv_check_sunset:
    mov     ecx, [r9 + SO_off_parts_count]
    cmp     ecx, 1
    jb      vv_fail

vv_next:
    inc     r10d
    jmp     vv_loop

vv_fail:
    mov     eax, CR_ERR_VERIFY
    jmp     vv_ret

vv_ok:
    xor     eax, eax
    jmp     vv_ret

vv_bad:
    mov     eax, CR_ERR_ARGS
vv_ret:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
Genesis_VerifyAnatomy ENDP

ENDIF ; GENESIS_VISUAL_VERIFY_INC

.CODE
END