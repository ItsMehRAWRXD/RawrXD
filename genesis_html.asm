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
    mov     rdi, [rbx + CR_off_pHtmlBuf]
    test    rdi, rdi
    jz      ha_bad

    mov     eax, [rbx + CR_off_html_len]   ; svg_len
    mov     DWORD PTR [rsp + 20h], eax     ; save svg_len

    ; Compute header length
    lea     rsi, szHtmlHeader
    xor     eax, eax
ha_hlen:
    cmp     BYTE PTR [rsi + rax], 0
    je      ha_hdone
    inc     eax
    jmp     ha_hlen
ha_hdone:
    mov     r8d, eax                 ; header_len

    ; Compute footer length
    lea     rsi, szHtmlFooter
    xor     eax, eax
ha_flen:
    cmp     BYTE PTR [rsi + rax], 0
    je      ha_fdone
    inc     eax
    jmp     ha_flen
ha_fdone:
    mov     r9d, eax                 ; footer_len

    ; Capacity check: svg_len + header_len + footer_len <= cap
    mov     edx, [rsp + 20h]         ; svg_len
    add     edx, r8d                 ; + header_len
    add     edx, r9d                 ; + footer_len
    cmp     edx, [rbx + CR_off_html_cap]
    ja      ha_cap

    ; Shift svg content right by header_len (byte-wise backward copy)
    ; source = buffer start, dest = buffer start + header_len
    mov     ecx, [rsp + 20h]         ; bytes to shift = svg_len
    mov     rsi, rdi
    add     rsi, rcx                 ; rsi = end of source (rcx zero-extended from ecx)
    mov     rdx, rdi
    add     rdx, r8                  ; rdx = end of dest (r8 zero-extended from r8d)
    add     rdx, rcx                 ; dest end = start + header_len + svg_len
    mov     rdi, rdx                 ; backward copy destination is rdi
    dec     rsi
    dec     rdi                      ; last destination byte (dec rdx left rdi one past the end)
    std
    rep movsb
    cld

    ; Copy header into gap at front (r8d bytes from szHtmlHeader to buffer start)
    lea     rsi, szHtmlHeader
    mov     rdi, [rbx + CR_off_pHtmlBuf]   ; dest = buffer start (reload; rdi was modified by shift)
    mov     rcx, rdi
    mov     ecx, r8d                       ; header_len bytes to copy
    rep movsb                              ; copy header_len bytes correctly

    ; Update length: svg_len + header_len
    mov     eax, [rsp + 20h]
    add     eax, r8d
    mov     [rbx + CR_off_html_len], eax

    ; Append footer
    mov     rcx, rbx
    lea     rdx, [szHtmlFooter]
    call    Genesis_SvgAppendStr
    test    eax, eax
    jnz     ha_ret

    xor     eax, eax
    jmp     ha_ret

ha_cap:
    mov     eax, CR_ERR_CAPACITY
    jmp     ha_ret

ha_bad:
    mov     eax, CR_ERR_ARGS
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
szHtmlFooter DB '</div></body></html>', 0

ENDIF ; GENESIS_HTML_INC

.CODE
END
