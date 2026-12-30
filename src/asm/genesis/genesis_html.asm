; ==============================================================================
; genesis_html.asm — Standalone HTML Document Assembly
; Wraps serialized SVG in a complete HTML5 document with CSS.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_HTML_INC
GENESIS_HTML_INC EQU 1

EXTERNDEF Genesis_SvgAppendStr:PROC

.CODE

; ------------------------------------------------------------------------------
; Genesis_HtmlAssemble
;   RCX = pCtx
;   pHtmlBuf currently holds [svg]. Transform to [header][svg][footer].
;   Approach:
;     1. Save svg_len = current html_len
;     2. Compute header_len
;     3. Check capacity for header + svg + footer
;     4. Shift svg content right by header_len (byte-wise backward copy)
;     5. Copy header into the gap at front
;     6. Set html_len = svg_len + header_len
;     7. Append footer via Genesis_SvgAppendStr
; ------------------------------------------------------------------------------
PUBLIC Genesis_HtmlAssemble
Genesis_HtmlAssemble PROC FRAME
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
    mov     eax, CR_ERR_ARGS
    test    rbx, rbx
    jz      ha_ret
    mov     r8, [rbx + CR_off_pHtmlBuf]
    test    r8, r8
    jz      ha_ret
    mov     r9d, [rbx + CR_off_html_len]
    lea     r10, [r9 + HTML_HEADER_LEN + HTML_FOOTER_LEN]
    mov     ecx, [rbx + CR_off_html_cap]
    mov     eax, CR_ERR_CAPACITY
    cmp     r10, rcx
    jae     ha_ret
    mov     ecx, r9d
ha_shift:
    test    ecx, ecx
    jz      ha_copy
    dec     ecx
    mov     al, BYTE PTR [r8 + rcx]
    mov     BYTE PTR [r8 + rcx + HTML_HEADER_LEN], al
    jmp     ha_shift
ha_copy:
    lea     rsi, szHtmlHeader
    mov     rdi, r8
    mov     ecx, HTML_HEADER_LEN
    rep     movsb
    add     r9d, HTML_HEADER_LEN
    mov     [rbx + CR_off_html_len], r9d
    mov     rcx, rbx
    lea     rdx, szHtmlFooter
    call    Genesis_SvgAppendStr
ha_ret:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_HtmlAssemble ENDP

.DATA
ALIGN 8
szHtmlHeader LABEL BYTE
    DB '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Genesis Creative Output</title><style>'
    DB 'body{margin:0;display:flex;justify-content:center;align-items:center;height:100vh;background:#0b1021;font-family:sans-serif;}'
    DB 'svg{background:#121933;border-radius:14px;box-shadow:0 24px 80px rgba(0,0,0,0.7);max-width:92vw;max-height:78vh;}'
    DB '@keyframes crankSpin{from{transform:rotate(0deg)}to{transform:rotate(360deg)}}'
    DB '@keyframes pedalLeft{from{transform:rotate(-22deg)}to{transform:rotate(52deg)}}'
    DB '@keyframes pedalRight{from{transform:rotate(52deg)}to{transform:rotate(-22deg)}}'
    DB '#crank{animation:crankSpin 1.6s linear infinite;transform-origin:416px 424px;}'
    DB '#legL{animation:pedalLeft 1.6s ease-in-out infinite alternate;transform-origin:420px 398px;}'
    DB '#legR{animation:pedalRight 1.6s ease-in-out infinite alternate;transform-origin:384px 398px;}'
    DB '</style></head><body><div style="display:flex;justify-content:center;align-items:center;height:100vh;">', 0
HTML_HEADER_LEN EQU $ - szHtmlHeader - 1
szHtmlFooter DB '</div></body></html>', 0
HTML_FOOTER_LEN EQU $ - szHtmlFooter - 1

ENDIF ; GENESIS_HTML_INC

.CODE
END