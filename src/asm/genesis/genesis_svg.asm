; ==============================================================================
; genesis_svg.asm — Native SVG Serialization
; Serializes the solved scene graph into standalone SVG markup.
; All entry points return CR_OK (0) or a CR_ERR_* status.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

.CONST
szSvgOpen   DB '<svg viewBox="0 0 800 600" xmlns="http://www.w3.org/2000/svg">', 0
szSvgClose  DB '</svg>', 0
szBgRect    DB '<rect x="0" y="0" width="800" height="600" fill="#0b1021"/>', 0
szGOpenA    DB '<g transform="translate(', 0
szGComma    DB ',', 0
szGParenClose DB ')">', 0
szGClose    DB '</g>', 0
szEllOpen   DB '<ellipse cx="', 0
szCircOpen  DB '<circle cx="', 0
szPathOpen  DB '<path d="', 0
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
szFillNone   DB '" fill="none', 0
szQuoteStroke DB '" stroke="', 0
szQuoteStrokeWidth DB '" stroke-width="', 0
szSelfClose DB '"/>', 0
szHex       DB '0123456789ABCDEF'

.CODE

ENTER3 MACRO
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
    mov     rsi, rdx
ENDM

LEAVE3 MACRO
    add     rsp, 40h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ENDM

PUTS MACRO s, fail
    mov     rcx, rbx
    lea     rdx, s
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     fail
ENDM

PUTN MACRO off, fail
    mov     rcx, rbx
    mov     edx, DWORD PTR [rsi + off]
    call    Genesis_SvgAppendS32
    test    eax, eax
    jnz     fail
ENDM

PUTH MACRO off, fail
    mov     rcx, rbx
    mov     edx, DWORD PTR [rsi + off]
    call    Genesis_SvgAppendHex
    test    eax, eax
    jnz     fail
ENDM

; Genesis_SvgSerialize: RCX = pCtx
PUBLIC Genesis_SvgSerialize
Genesis_SvgSerialize PROC FRAME
    ENTER3
    mov     eax, CR_ERR_ARGS
    test    rbx, rbx
    jz      svg_ret
    cmp     QWORD PTR [rbx + CR_off_pHtmlBuf], 0
    je      svg_ret
    PUTS    szSvgOpen, svg_ret
    PUTS    szBgRect, svg_ret
    mov     rsi, [rbx + CR_off_pScene]
    test    rsi, rsi
    jz      svg_close
    xor     edi, edi
svg_obj_loop:
    cmp     edi, [rbx + CR_off_scene_count]
    jae     svg_close
    mov     rcx, rbx
    mov     rdx, rsi
    call    Genesis_SvgEmitObjectGroup
    test    eax, eax
    jnz     svg_ret
    add     rsi, SIZEOF SCENE_OBJECT
    inc     edi
    jmp     svg_obj_loop
svg_close:
    PUTS    szSvgClose, svg_ret
svg_ret:
    LEAVE3
Genesis_SvgSerialize ENDP

; Genesis_SvgEmitObjectGroup: RCX = pCtx, RDX = SCENE_OBJECT*
PUBLIC Genesis_SvgEmitObjectGroup
Genesis_SvgEmitObjectGroup PROC FRAME
    ENTER3
    PUTS    szGOpenA, oge_ret
    PUTN    SO_off_x_pos, oge_ret
    PUTS    szGComma, oge_ret
    PUTN    SO_off_y_pos, oge_ret
    PUTS    szGParenClose, oge_ret
    mov     eax, [rsi + SO_off_parts_count]
    test    eax, eax
    jz      oge_close
    mov     DWORD PTR [rsp + 20h], eax
    mov     eax, [rsi + SO_off_parts_base]
    mov     ecx, eax
    add     ecx, DWORD PTR [rsp + 20h]
    cmp     ecx, [rbx + CR_off_parts_count]
    ja      oge_bad
    mov     rdi, [rbx + CR_off_pParts]
    test    rdi, rdi
    jz      oge_bad
    imul    rax, SIZEOF GEOM_PART
    add     rdi, rax
oge_part_loop:
    mov     rcx, rbx
    mov     rdx, rdi
    call    Genesis_SvgEmitPart
    test    eax, eax
    jnz     oge_ret
    add     rdi, SIZEOF GEOM_PART
    dec     DWORD PTR [rsp + 20h]
    jnz     oge_part_loop
oge_close:
    PUTS    szGClose, oge_ret
oge_ret:
    LEAVE3
oge_bad:
    mov     eax, CR_ERR_ARGS
    jmp     oge_ret
Genesis_SvgEmitObjectGroup ENDP

; Genesis_SvgEmitPart: RCX = pCtx, RDX = GEOM_PART*
PUBLIC Genesis_SvgEmitPart
Genesis_SvgEmitPart PROC FRAME
    ENTER3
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
    xor     eax, eax
    jmp     sp_ret
sp_ellipse:
    PUTS    szEllOpen, sp_ret
    PUTN    GP_off_cenX, sp_ret
    PUTS    szCommaCy, sp_ret
    PUTN    GP_off_cenY, sp_ret
    PUTS    szQuoteRx, sp_ret
    PUTN    GP_off_rx, sp_ret
    PUTS    szQuoteRy, sp_ret
    PUTN    GP_off_ry, sp_ret
    jmp     sp_fill
sp_circle:
    PUTS    szCircOpen, sp_ret
    PUTN    GP_off_cenX, sp_ret
    PUTS    szCommaCy, sp_ret
    PUTN    GP_off_cenY, sp_ret
    PUTS    szQuoteR, sp_ret
    PUTN    GP_off_rx, sp_ret
    jmp     sp_fill
sp_rect:
    PUTS    szRectOpen, sp_ret
    PUTN    GP_off_cenX, sp_ret
    PUTS    szCommaY, sp_ret
    PUTN    GP_off_cenY, sp_ret
    PUTS    szQuoteWidth, sp_ret
    PUTN    GP_off_rx, sp_ret
    PUTS    szQuoteHeight, sp_ret
    PUTN    GP_off_ry, sp_ret
sp_fill:
    PUTS    szQuoteFill, sp_ret
    PUTH    GP_off_color, sp_ret
    jmp     sp_stroke
sp_line:
    PUTS    szLineOpen, sp_ret
    PUTN    GP_off_cenX, sp_ret
    PUTS    szCommaY1, sp_ret
    PUTN    GP_off_cenY, sp_ret
    PUTS    szQuoteX2, sp_ret
    PUTN    GP_off_rx, sp_ret
    PUTS    szCommaY2, sp_ret
    PUTN    GP_off_ry, sp_ret
    jmp     sp_stroke
sp_path:
    PUTS    szPathOpen, sp_ret
    mov     rdi, [rbx + CR_off_pPathStr]
    test    rdi, rdi
    jz      sp_none
    mov     eax, [rsi + GP_off_path_off]
    mov     ecx, [rsi + GP_off_path_len]
    lea     edx, [rax + rcx]
    cmp     edx, [rbx + CR_off_path_off]
    ja      sp_none
    add     rdi, rax
    mov     DWORD PTR [rsp + 20h], ecx
sp_path_loop:
    cmp     DWORD PTR [rsp + 20h], 0
    je      sp_none
    mov     rcx, rbx
    movzx   edx, BYTE PTR [rdi]
    call    Genesis_SvgAppendChar
    test    eax, eax
    jnz     sp_ret
    inc     rdi
    dec     DWORD PTR [rsp + 20h]
    jmp     sp_path_loop
sp_none:
    PUTS    szFillNone, sp_ret
sp_stroke:
    cmp     DWORD PTR [rsi + GP_off_stroke_color], 0
    je      sp_close
    PUTS    szQuoteStroke, sp_ret
    PUTH    GP_off_stroke_color, sp_ret
    PUTS    szQuoteStrokeWidth, sp_ret
    ; Geometry stores stroke width in hundredths of a pixel.
    mov     eax, [rsi + GP_off_stroke_width]
    xor     edx, edx
    mov     ecx, 100
    div     ecx
    test    eax, eax
    jnz     sp_sw
    inc     eax
sp_sw:
    mov     edx, eax
    mov     rcx, rbx
    call    Genesis_SvgAppendU32
    test    eax, eax
    jnz     sp_ret
sp_close:
    PUTS    szSelfClose, sp_ret
sp_ret:
    LEAVE3
Genesis_SvgEmitPart ENDP

; Genesis_SvgAppendStr: RCX = pCtx, RDX = string
PUBLIC Genesis_SvgAppendStr
Genesis_SvgAppendStr PROC
    mov     eax, CR_ERR_ARGS
    test    rcx, rcx
    jz      sas_ret
    test    rdx, rdx
    jz      sas_ret
    mov     r8, [rcx + CR_off_pHtmlBuf]
    test    r8, r8
    jz      sas_ret
    xor     r9d, r9d
sas_len:
    cmp     BYTE PTR [rdx + r9], 0
    je      sas_fit
    inc     r9d
    jmp     sas_len
sas_fit:
    mov     r10d, [rcx + CR_off_html_len]
    lea     r11, [r10 + r9]
    mov     eax, [rcx + CR_off_html_cap]
    cmp     r11, rax
    jae     sas_cap
    mov     [rcx + CR_off_html_len], r11d
    add     r8, r10
    xor     ecx, ecx
sas_cp:
    mov     al, BYTE PTR [rdx + rcx]
    mov     BYTE PTR [r8 + rcx], al
    inc     ecx
    test    al, al
    jnz     sas_cp
    xor     eax, eax
sas_ret:
    ret
sas_cap:
    mov     eax, CR_ERR_CAPACITY
    ret
Genesis_SvgAppendStr ENDP

; Genesis_SvgAppendChar: RCX = pCtx, DL = char
PUBLIC Genesis_SvgAppendChar
Genesis_SvgAppendChar PROC
    mov     eax, CR_ERR_ARGS
    test    rcx, rcx
    jz      sac_ret
    mov     r8, [rcx + CR_off_pHtmlBuf]
    test    r8, r8
    jz      sac_ret
    mov     r9d, [rcx + CR_off_html_len]
    lea     r10d, [r9d + 1]
    cmp     r10d, [rcx + CR_off_html_cap]
    jae     sac_cap
    mov     BYTE PTR [r8 + r9], dl
    mov     BYTE PTR [r8 + r10], 0
    mov     [rcx + CR_off_html_len], r10d
    xor     eax, eax
sac_ret:
    ret
sac_cap:
    mov     eax, CR_ERR_CAPACITY
    ret
Genesis_SvgAppendChar ENDP

; Genesis_SvgAppendU32: RCX = pCtx, EDX = value
PUBLIC Genesis_SvgAppendU32
Genesis_SvgAppendU32 PROC FRAME
    sub     rsp, 48h
    .ALLOCSTACK 48h
    .ENDPROLOG
    mov     r8, rcx
    mov     eax, edx
    lea     r9, [rsp + 3Fh]
    mov     BYTE PTR [r9], 0
    mov     r10d, 10
sau_loop:
    xor     edx, edx
    div     r10d
    add     dl, '0'
    dec     r9
    mov     BYTE PTR [r9], dl
    test    eax, eax
    jnz     sau_loop
    mov     rcx, r8
    mov     rdx, r9
    call    Genesis_SvgAppendStr
    add     rsp, 48h
    ret
Genesis_SvgAppendU32 ENDP

; Genesis_SvgAppendS32: RCX = pCtx, EDX = value
PUBLIC Genesis_SvgAppendS32
Genesis_SvgAppendS32 PROC FRAME
    ENTER3
    mov     edi, esi
    test    edi, edi
    jns     s32_pos
    mov     dl, '-'
    call    Genesis_SvgAppendChar
    test    eax, eax
    jnz     s32_ret
    neg     edi
s32_pos:
    mov     rcx, rbx
    mov     edx, edi
    call    Genesis_SvgAppendU32
s32_ret:
    LEAVE3
Genesis_SvgAppendS32 ENDP

; Genesis_SvgAppendHex: RCX = pCtx, EDX = 0xRRGGBB
PUBLIC Genesis_SvgAppendHex
Genesis_SvgAppendHex PROC FRAME
    sub     rsp, 38h
    .ALLOCSTACK 38h
    .ENDPROLOG
    mov     r8, rcx
    lea     r9, szHex
    mov     BYTE PTR [rsp + 20h], '#'
    mov     BYTE PTR [rsp + 27h], 0
    mov     ecx, 6
hex_loop:
    mov     eax, edx
    and     eax, 0Fh
    mov     al, BYTE PTR [r9 + rax]
    mov     BYTE PTR [rsp + 20h + rcx], al
    shr     edx, 4
    dec     ecx
    jnz     hex_loop
    mov     rcx, r8
    lea     rdx, [rsp + 20h]
    call    Genesis_SvgAppendStr
    add     rsp, 38h
    ret
Genesis_SvgAppendHex ENDP

END
