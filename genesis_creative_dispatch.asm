; ==============================================================================
; genesis_creative_dispatch.asm — Native Creative CLI Dispatch
; Parses --draw and invokes the creative generation engine.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_CREATIVE_DISPATCH_INC
GENESIS_CREATIVE_DISPATCH_INC EQU 1

; Draw mode flag (added to genesis_g19.inc MODE_* bits)
MODE_DRAW           EQU 00000200h
PUBLIC MODE_DRAW

EXTERNDEF Genesis_CreativeDraw:PROC
EXTERNDEF Genesis_CreativeInit:PROC
EXTERNDEF Genesis_CreativeDestroy:PROC

.CODE

; ------------------------------------------------------------------------------
; Genesis_CreativeDispatch
;   RCX = pCtx, RDX = pPromptW, R8D = promptLenW, R9 = pSavePathW
;   Entry point invoked by genesis_main.asm for MODE_DRAW.
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeDispatch
Genesis_CreativeDispatch PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    call    Genesis_CreativeDraw
    ret
Genesis_CreativeDispatch ENDP

ENDIF ; GENESIS_CREATIVE_DISPATCH_INC

.CODE
END