; ==============================================================================
; genesis_animation.asm — CSS Keyframe Synthesis
; Generates CSS animation for articulated parts (crank spin, leg pedaling).
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_ANIMATION_INC
GENESIS_ANIMATION_INC EQU 1

EXTERNDEF Genesis_SvgAppendStr:PROC

.CODE

; ------------------------------------------------------------------------------
; Genesis_AnimationEmit
;   RCX = pCtx
;   Appends <style> block with @keyframes for crank spin and leg pedaling.
; ------------------------------------------------------------------------------
PUBLIC Genesis_AnimationEmit
Genesis_AnimationEmit PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx
    test    rbx, rbx
    jz      an_bad

    mov     rcx, rbx
    lea     rdx, [szStyleOpen]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     an_ret

    ; crank spin keyframes
    mov     rcx, rbx
    lea     rdx, [szKeyframeSpin]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     an_ret

    ; pedal left/right keyframes
    mov     rcx, rbx
    lea     rdx, [szKeyframePedalL]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     an_ret

    mov     rcx, rbx
    lea     rdx, [szKeyframePedalR]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     an_ret

    ; style close
    mov     rcx, rbx
    lea     rdx, [szStyleClose]
    call    Genesis_SvgAppendStr

    xor     eax, eax
    jmp     an_ret

an_bad:
    mov     eax, CR_ERR_ARGS
an_ret:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_AnimationEmit ENDP

.DATA
ALIGN 8
szStyleOpen    DB '<style>', 0
szKeyframeSpin DB '@keyframes crankSpin{from{transform:rotate(0deg)}to{transform:rotate(360deg)}}', 0
szKeyframePedalL DB '@keyframes pedalLeft{from{transform:rotate(-22deg)}to{transform:rotate(52deg)}}', 0
szKeyframePedalR DB '@keyframes pedalRight{from{transform:rotate(52deg)}to{transform:rotate(-22deg)}}', 0
szStyleClose   DB '</style>', 0

ENDIF ; GENESIS_ANIMATION_INC

.CODE
END