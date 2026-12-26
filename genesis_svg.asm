; ==============================================================================
; genesis_svg.asm — Native SVG Serialization
; Serializes the solved scene graph into standalone SVG markup.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_SVG_INC
GENESIS_SVG_INC EQU 1

EXTERN ExitProcess:PROC

.CODE

; ------------------------------------------------------------------------------
; Genesis_SvgSerialize
;   RCX = pCtx
;   Appends <svg> ... </svg> with all solved parts into pHtmlBuf.
; ------------------------------------------------------------------------------
PUBLIC Genesis_SvgSerialize
Genesis_SvgSerialize PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG

    mov     rbx, rcx

    mov     rdi, [rbx + CR_off_pHtmlBuf]
    test    rdi, rdi
    jz      svg_bad

    mov     rcx, rbx
    lea     rdx, [szSvgOpen]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     svg_ret   ; nonzero status is an error; 0 is success
svg_check2:

    ; Background layer (drawn before scene geometry)
    mov     rcx, rbx
    lea     rdx, [szBgRect]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     svg_ret   ; nonzero status is an error; 0 is success

    mov     rsi, [rbx + CR_off_pScene]
    mov     ecx, [rbx + CR_off_scene_count]
    test    rsi, rsi
    jz      svg_close
    test    ecx, ecx
    jz      svg_close

    mov     [rsp + 28h], ecx       ; scene_count (ecx is volatile across calls)
    mov     DWORD PTR [rsp + 30h], 0 ; object index
svg_obj_loop:
    mov     ecx, [rsp + 28h]
    cmp     [rsp + 30h], ecx
    jae     svg_close
    mov     eax, [rsp + 30h]
    imul    rax, SIZEOF SCENE_OBJECT
    add     rax, rsi
    mov     r10, rax

    mov     rcx, rbx
    mov     rdx, r10
    call    Genesis_SvgEmitObjectGroup
    test    eax, eax
    jnz     svg_ret   ; nonzero status is an error; 0 is success

    inc     DWORD PTR [rsp + 30h]
    jmp     svg_obj_loop

svg_close:
    mov     rcx, rbx
    lea     rdx, [szSvgClose]
    call    Genesis_SvgAppendStr

svg_ret:
    add     rsp, 40h
    pop     rdi
    pop     rsi
    pop     rbx
    ret

svg_bad:
    mov     eax, CR_ERR_ARGS
    jmp     svg_ret
Genesis_SvgSerialize ENDP

; ------------------------------------------------------------------------------
; Genesis_SvgEmitObjectGroup
;   RCX = pCtx, RDX = &scene[i]
; ------------------------------------------------------------------------------
PUBLIC Genesis_SvgEmitObjectGroup
Genesis_SvgEmitObjectGroup PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r13
    .PUSHREG r13
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx

    ; <g transform="translate(X,Y)">
    mov     rcx, rbx
    lea     rdx, [szGOpenA]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     oge_ret

    mov     rcx, rbx
    mov     edx, [rsi + SO_off_x_pos]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szGComma]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     oge_ret

    mov     rcx, rbx
    mov     edx, [rsi + SO_off_y_pos]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szGParenClose]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     oge_ret

    ; Parts
    mov     ecx, [rsi + SO_off_parts_base]
    mov     edx, [rsi + SO_off_parts_count]
    test    edx, edx
    jz      oge_close

    mov     r10d, ecx
    mov     r11d, edx
    mov     r13, [rbx + CR_off_pParts]

    test    r13, r13
    jz      oge_bad_parts

    ; (removed) the group must stay open until its parts are emitted

oge_part_loop:
    mov     rax, r10
    imul    rax, SIZEOF GEOM_PART
    add     rax, r13
    mov     rdi, rax

    mov     rcx, rbx
    mov     rdx, rdi
    mov     [rsp + 20h], r10d          ; part index (r10 is volatile)
    mov     DWORD PTR [rsp + 24h], r11d ; remaining part count (r11 is volatile)
    call    Genesis_SvgEmitPart
    mov     r10d, [rsp + 20h]
    mov     r11d, [rsp + 24h]
    test    eax, eax
    jnz     oge_ret

    inc     r10d
    dec     r11d
    jnz     oge_part_loop

oge_close:
    mov     rcx, rbx
    lea     rdx, [szGClose]
    call    Genesis_SvgAppendStr

oge_ret:
    add     rsp, 28h
    pop     r13
    pop     rdi
    pop     rsi
    pop     rbx
    ret

oge_bad_parts:
    mov     eax, CR_ERR_ARGS
    jmp     oge_ret

Genesis_SvgEmitObjectGroup ENDP

; ------------------------------------------------------------------------------
; Genesis_SvgEmitPart
;   RCX = pCtx, RDX = &part
; ------------------------------------------------------------------------------
PUBLIC Genesis_SvgEmitPart
Genesis_SvgEmitPart PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx

    mov     eax, [rsi + GP_off_kind]
    cmp     eax, PART_ELLIPSE
    je      sp_ellipse
    cmp     eax, PART_CIRCLE
    je      sp_circle
    cmp     eax, PART_PATH
    je      sp_path
    cmp     eax, PART_LINE
    je      sp_line
    cmp     eax, PART_RECT
    je      sp_rect
    jmp     sp_done

sp_ellipse:
    mov     rcx, rbx
    lea     rdx, [szEllOpen]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     sp_ret

    mov     rcx, rbx
    mov     edx, [rsi + GP_off_cenX]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szCommaCy]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     sp_ret

    mov     rcx, rbx
    mov     edx, [rsi + GP_off_cenY]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szQuoteRx]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     sp_ret

    mov     rcx, rbx
    mov     edx, [rsi + GP_off_rx]
    call    Genesis_SvgAppendU32
    mov     rcx, rbx
    lea     rdx, [szQuoteRy]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     sp_ret

    mov     rcx, rbx
    mov     edx, [rsi + GP_off_ry]
    call    Genesis_SvgAppendU32
    jmp sp_attr_tail

sp_circle:
    mov     rcx, rbx
    lea     rdx, [szCircOpen]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_cenX]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szCommaCy]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_cenY]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szQuoteR]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_rx]
    call    Genesis_SvgAppendU32
    jmp sp_attr_tail

sp_path:
    mov     rcx, rbx
    lea     rdx, [szPathOpen]
    call    Genesis_SvgAppendStr
    ; emit path d-string from path buffer
    mov     eax, [rsi + GP_off_path_off]
    mov     rdx, [rbx + CR_off_pPathStr]
    test    rdx, rdx              ; pPathStr not allocated -> skip path d-string
    jz      sp_path_close
    add     rdx, rax
    mov     rcx, rbx
    call    Genesis_SvgAppendStr

sp_path_close:
    mov     rcx, rbx
    lea     rdx, [szPathClose]
    call    Genesis_SvgAppendStr
    jmp sp_attr_tail

sp_line:
    mov     rcx, rbx
    lea     rdx, [szLineOpen]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_cenX]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szCommaY1]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_cenY]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szQuoteX2]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_rx]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szCommaY2]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_ry]
    call    Genesis_SvgAppendS32
    jmp sp_attr_tail

sp_rect:
    mov     rcx, rbx
    lea     rdx, [szRectOpen]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_cenX]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szCommaY]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_cenY]
    call    Genesis_SvgAppendS32
    mov     rcx, rbx
    lea     rdx, [szQuoteWidth]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_rx]
    call    Genesis_SvgAppendU32
    mov     rcx, rbx
    lea     rdx, [szQuoteHeight]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_ry]
    call    Genesis_SvgAppendU32

sp_attr_tail:
    ; fill color
    mov     rcx, rbx
    lea     rdx, [szQuoteFill]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_color]
    call    Genesis_SvgAppendHex

    ; stroke if nonzero
    mov     eax, [rsi + GP_off_stroke_color]
    test    eax, eax
    jz      sp_close
    mov     [rsp + 20h], eax       ; AppendStr returns status in EAX
    mov     rcx, rbx
    lea     rdx, [szQuoteStroke]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsp + 20h]
    call    Genesis_SvgAppendHex
    mov     rcx, rbx
    lea     rdx, [szQuoteStrokeWidth]
    call    Genesis_SvgAppendStr
    mov     rcx, rbx
    mov     edx, [rsi + GP_off_stroke_width]
    call    Genesis_SvgAppendU32

sp_close:
    mov     rcx, rbx
    lea     rdx, [szSelfClose]
    call    Genesis_SvgAppendStr

sp_done:
    xor     eax, eax
    jmp     sp_ret

sp_bad:
    mov     eax, CR_ERR_ARGS
sp_ret:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
Genesis_SvgEmitPart ENDP

; ------------------------------------------------------------------------------
; Genesis_SvgAppendStr — append NUL-terminated ASCII to html buffer
;   RCX = pCtx, RDX = string
; ------------------------------------------------------------------------------
PUBLIC Genesis_SvgAppendStr
Genesis_SvgAppendStr PROC FRAME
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
    mov     rsi, rdx

    mov     rdi, [rbx + CR_off_pHtmlBuf]
    mov     ecx, [rbx + CR_off_html_len]
    test    rdi, rdi
    jz      sas_bad
    test    rsi, rsi
    jz      sas_ok

    xor     r10d, r10d
sas_len:
    cmp     BYTE PTR [rsi + r10], 0
    je      sas_copy
    inc     r10d
    jmp     sas_len

sas_copy:
    mov     edx, ecx
    add     edx, r10d
    cmp     edx, [rbx + CR_off_html_cap]
    ja      sas_cap

    xor     r11d, r11d
    lea     r9, [rdi + rcx]            ; dest base = buffer + current length
sas_cp:
    cmp     r11d, r10d
    je      sas_cp_done
    mov     al, BYTE PTR [rsi + r11]
    mov     BYTE PTR [r9 + r11], al
    inc     r11d
    jmp     sas_cp
sas_cp_done:
    mov     BYTE PTR [r9 + r10], 0
    add     ecx, r10d
    mov     [rbx + CR_off_html_len], ecx
    xor     eax, eax
    jmp     sas_ret

sas_cap:
    mov     eax, CR_ERR_CAPACITY
    jmp     sas_ret

sas_ok:
    xor     eax, eax
    jmp     sas_ret

sas_bad:
    mov     eax, CR_ERR_ARGS
sas_ret:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_SvgAppendStr ENDP

; ------------------------------------------------------------------------------
; Genesis_SvgAppendU32 — append unsigned decimal
;   RCX = pCtx, EDX = value
; ------------------------------------------------------------------------------
PUBLIC Genesis_SvgAppendU32
Genesis_SvgAppendU32 PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG

    mov     rbx, rcx
    mov     eax, edx
    lea     r10, [rsp + 20h]      ; temp digit buffer (reversed), above shadow space
    mov     rdi, r10
    xor     r8d, r8d              ; digit count

sau_loop:
    xor     edx, edx
    mov     r9d, 10
    div     r9d
    add     dl, '0'
    mov     BYTE PTR [rdi], dl
    inc     rdi
    inc     r8d
    test    eax, eax
    jnz     sau_loop

    ; digits are reversed; emit in reverse order via AppendChar
    mov     rsi, r10
    add     rsi, r8
    dec     rsi
sau_emit:
    mov     dl, BYTE PTR [rsi]
    mov     rcx, rbx
    call    Genesis_SvgAppendChar
    dec     rsi
    dec     r8d
    jnz     sau_emit

    xor     eax, eax
    add     rsp, 40h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_SvgAppendU32 ENDP

; ------------------------------------------------------------------------------
; Genesis_SvgAppendS32 — append signed 32-bit decimal
;   RCX = pCtx, EDX = value
; ------------------------------------------------------------------------------
PUBLIC Genesis_SvgAppendS32
Genesis_SvgAppendS32 PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx
    test    edx, edx
    jns     sas32_positive

    ; negative: emit '-' then negate
    mov     [rsp + 18h], edx       ; AppendChar takes the sign in DL; keep the value
    mov     rcx, rbx
    mov     dl, '-'
    call    Genesis_SvgAppendChar
    mov     edx, [rsp + 18h]
    neg     edx

sas32_positive:
    mov     eax, edx
    mov     rcx, rbx
    call    Genesis_SvgAppendU32
    jmp     sas32_ret

sas32_ret:
    add     rsp, 20h
    pop     rbx
    ret
Genesis_SvgAppendS32 ENDP

; ------------------------------------------------------------------------------
; Genesis_SvgAppendHex — append #RRGGBB from DWORD color
;   RCX = pCtx, EDX = color
; ------------------------------------------------------------------------------
PUBLIC Genesis_SvgAppendHex
Genesis_SvgAppendHex PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    mov     rbx, rcx
    mov     [rsp + 28h], edx       ; save color: AppendStr clobbers RDX

    mov     rcx, rbx
    lea     rdx, [szHash]
    call    Genesis_SvgAppendStr
    mov     edx, [rsp + 28h]       ; restore color
    mov     r9d, edx

    ; emit 6 hex digits: shift 28, 24, 20, 16, 12, 8, 4, 0 but only need 6 nibbles
    ; Actually for #RRGGBB we need shifts 28,24,20,16,12,8 then 4,0 would be 8 digits.
    ; We want 6 hex digits = shifts 28,24,20,16,12,8
    mov     r8d, 20
sah_loop:
    mov     eax, r9d               ; color preserved across AppendChar (which takes DL)
    mov     cl, r8b
    shr     eax, cl
    and     eax, 0Fh
    cmp     eax, 9
    jbe     sah_digit
    add     eax, 'A' - 10
    jmp     sah_emit_char
sah_digit:
    add     eax, '0'
sah_emit_char:
    mov     dl, al
    mov     rcx, rbx
    call    Genesis_SvgAppendChar

    sub     r8d, 4
    jns     sah_loop

    xor     eax, eax
    add     rsp, 30h
    pop     rbx
    ret
Genesis_SvgAppendHex ENDP

; ------------------------------------------------------------------------------
; Genesis_SvgAppendChar — append single char (in DL)
;   RCX = pCtx, DL = char
; ------------------------------------------------------------------------------
PUBLIC Genesis_SvgAppendChar
Genesis_SvgAppendChar PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rdi, [rbx + CR_off_pHtmlBuf]
    mov     ecx, [rbx + CR_off_html_len]
    test    rdi, rdi
    jz      sac_bad

    cmp     ecx, [rbx + CR_off_html_cap]
    jae     sac_cap

    mov     BYTE PTR [rdi + rcx], dl
    inc     ecx
    mov     BYTE PTR [rdi + rcx], 0
    mov     [rbx + CR_off_html_len], ecx
    xor     eax, eax
    jmp     sac_ret

sac_cap:
    mov     eax, CR_ERR_CAPACITY
    jmp     sac_ret

sac_bad:
    mov     eax, CR_ERR_ARGS
sac_ret:
    add     rsp, 28h
    pop     rbx
    ret
Genesis_SvgAppendChar ENDP

; ------------------------------------------------------------------------------
; SVG markup constants
; ------------------------------------------------------------------------------
.DATA
ALIGN 8
szSvgOpen   DB '<svg viewBox="0 0 800 600" xmlns="http://www.w3.org/2000/svg">', 0
szSvgClose  DB '</svg>', 0
szBgRect    DB '<rect x="0" y="0" width="800" height="600" fill="#0b1021"/>', 0
szGOpenA    DB '<g transform="translate(', 0
szGComma    DB ',', 0
szGParenClose DB ')>', 0
szGClose    DB '</g>', 0
szEllOpen   DB '<ellipse cx="', 0
szCircOpen  DB '<circle cx="', 0
szPathOpen  DB '<path d="', 0
szPathClose DB 0                    ; d attribute is closed by szQuoteFill
szLineOpen  DB '<line x1="', 0
szRectOpen  DB '<rect x="', 0
szCommaCy   DB '" cy="', 0
szQuoteRx   DB '" rx="', 0
szQuoteRy   DB '" ry="', 0
szQuoteR    DB '" r="', 0
szCommaY1   DB '" y1="', 0
szQuoteX2   DB '" x2="', 0
szCommaY2   DB '" y2="', 0
szCommaY    DB '" y="', 0
szQuoteWidth DB '" width="', 0
szQuoteHeight DB '" height="', 0
szQuoteFill  DB '" fill="', 0
szQuoteStroke DB '" stroke="', 0
szQuoteStrokeWidth DB '" stroke-width="', 0
szHash      DB '#', 0
szSelfClose DB '"/>', 0

ENDIF ; GENESIS_SVG_INC

.CODE
END