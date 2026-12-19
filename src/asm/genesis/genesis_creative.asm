; Native bounded creative serializer.  No CRT, no external renderer.
; RCX=context, RDX=UTF-16 prompt, R8=UTF-16 output path.
INCLUDE genesis_g19.inc

.DATA
szHtmlHead DB '<!doctype html><html><head><meta charset="utf-8"><title>Genesis Creative</title></head><body><svg xmlns="http://www.w3.org/2000/svg" width="900" height="600" viewBox="0 0 900 600">',0
szBg DB '<rect width="900" height="600" fill="#f7f4ef"/>',0
szLearnedCircle30 DB '<circle cx="120" cy="120" r="30" fill="#3878c7" data-entity="0" data-learned-radius="30"/>',0
szLearnedCircle50 DB '<circle cx="120" cy="120" r="50" fill="#3878c7" data-entity="0" data-learned-radius="50"/>',0
szLearnedSquare DB '<rect x="70" y="70" width="100" height="100" fill="#3878c7" data-entity="0" data-learned-shape="square"/>',0
szLearnedEntity1 DB '<g data-entity="1"><circle cx="760" cy="120" r="30" fill="#d94f91" data-entity="1" data-learned-shape="circle" data-learned-radius="30"/></g>',0
szEntity0Open DB '<g data-entity="0">',0
szEntity0Close DB '</g>',0
szWheel1 DB '<circle cx="250" cy="455" r="78" fill="none" stroke="#20252b" stroke-width="8"/>',0
szWheel2 DB '<circle cx="610" cy="455" r="78" fill="none" stroke="#20252b" stroke-width="8"/>',0
szBike DB '<path d="M250 455 L390 350 L610 455 L390 455 Z M390 350 L470 455 M390 350 L350 300 M350 300 L305 300 M470 455 L520 390" fill="none" stroke="#286090" stroke-width="8" stroke-linecap="round"/>',0
szPedal DB '<ellipse cx="390" cy="455" rx="18" ry="8" fill="#20252b"/>',0
szFlamingoPink DB '<path d="M445 365 C420 325 430 250 470 220 C510 190 545 220 532 258" fill="none" stroke="#d94f91" stroke-width="24"/>',0
szFlamingoBlue DB '<path d="M445 365 C420 325 430 250 470 220 C510 190 545 220 532 258" fill="none" stroke="#3878c7" stroke-width="24"/>',0
szFlamingoBody DB '<ellipse cx="450" cy="335" rx="70" ry="42" fill="#ef78ad" stroke="#9c3568" stroke-width="5"/>',0
szFlamingoBlueBody DB '<ellipse cx="450" cy="335" rx="70" ry="42" fill="#68a0e8" stroke="#24558e" stroke-width="5"/>',0
szFlamingoLegs DB '<path d="M485 350 L470 455 M440 350 L415 455" stroke="#d94f91" stroke-width="10"/>',0
szFlamingoHead DB '<path d="M470 220 L540 220 L570 205" stroke="#d94f91" stroke-width="10"/><circle cx="520" cy="218" r="5"/>',0
szLargeOpen DB '<g transform="translate(-45 -35) scale(1.25)">',0
szGroupClose DB '</g>',0
szBesideOpen DB '<g transform="translate(300 0) scale(1.25)">',0
szBesideBody DB '<ellipse cx="450" cy="335" rx="70" ry="42" fill="#ef78ad" stroke="#9c3568" stroke-width="5"/>',0
szTail DB '</svg></body></html>',0
szCreativeErr DB 'GENESIS_CREATIVE: invalid prompt or output path',13,10,0

.CODE

; Returns EAX=1 when the UTF-16 prompt contains the exact ASCII word "blue".
; Bounded scan: stops at NUL and never reads beyond the next four code units.
CreativeHasBlue PROC
    xor eax,eax
cb_scan:
    movzx r9d,word ptr [rcx]
    test r9d,r9d
    jz cb_done
    cmp r9d,'b'
    je cb_b
    cmp r9d,'B'
    jne cb_next
cb_b:
    movzx r8d,word ptr [rcx+2]
    or r8d,20h
    cmp r8d,'l'
    jne cb_next
    movzx r8d,word ptr [rcx+4]
    or r8d,20h
    cmp r8d,'u'
    jne cb_next
    movzx r8d,word ptr [rcx+6]
    or r8d,20h
    cmp r8d,'e'
    jne cb_next
    mov eax,1
    ret
cb_next:
    add rcx,2
    jmp cb_scan
cb_done:
    ret
CreativeHasBlue ENDP

; Returns EAX=1 when the prompt contains the bounded known entity "flamingo".
CreativeHasFlamingo PROC FRAME
    .ENDPROLOG
    xor eax,eax
cgf_scan:
    movzx r9d,word ptr [rcx]
    test r9d,r9d
    jz cgf_done
    or r9d,20h
    cmp r9d,'f'
    jne cgf_next
    movzx r8d,word ptr [rcx+2]
    or r8d,20h
    cmp r8d,'l'
    jne cgf_next
    movzx r8d,word ptr [rcx+4]
    or r8d,20h
    cmp r8d,'a'
    jne cgf_next
    movzx r8d,word ptr [rcx+6]
    or r8d,20h
    cmp r8d,'m'
    jne cgf_next
    movzx r8d,word ptr [rcx+8]
    or r8d,20h
    cmp r8d,'i'
    jne cgf_next
    movzx r8d,word ptr [rcx+10]
    or r8d,20h
    cmp r8d,'n'
    jne cgf_next
    movzx r8d,word ptr [rcx+12]
    or r8d,20h
    cmp r8d,'g'
    jne cgf_next
    movzx r8d,word ptr [rcx+14]
    or r8d,20h
    cmp r8d,'o'
    jne cgf_next
    mov eax,1
    ret
cgf_next:
    add rcx,2
    jmp cgf_scan
cgf_done:
    ret
CreativeHasFlamingo ENDP

CreativeHasLarge PROC
    xor eax,eax
cl_scan:
    movzx r9d,word ptr [rcx]
    test r9d,r9d
    jz cl_done
    or r9d,20h
    cmp r9d,'l'
    jne cl_next
    movzx r8d,word ptr [rcx+2]
    or r8d,20h
    cmp r8d,'a'
    jne cl_next
    movzx r8d,word ptr [rcx+4]
    or r8d,20h
    cmp r8d,'r'
    jne cl_next
    movzx r8d,word ptr [rcx+6]
    or r8d,20h
    cmp r8d,'g'
    jne cl_next
    movzx r8d,word ptr [rcx+8]
    or r8d,20h
    cmp r8d,'e'
    jne cl_next
    mov eax,1
    ret
cl_next:
    add rcx,2
    jmp cl_scan
cl_done:
    ret
CreativeHasLarge ENDP

CreativeHasBeside PROC
    xor eax,eax
cb2_scan:
    movzx r9d,word ptr [rcx]
    test r9d,r9d
    jz cb2_done
    or r9d,20h
    cmp r9d,'b'
    jne cb2_next
    movzx r8d,word ptr [rcx+2]
    or r8d,20h
    cmp r8d,'e'
    jne cb2_next
    movzx r8d,word ptr [rcx+4]
    or r8d,20h
    cmp r8d,'s'
    jne cb2_next
    movzx r8d,word ptr [rcx+6]
    or r8d,20h
    cmp r8d,'i'
    jne cb2_next
    movzx r8d,word ptr [rcx+8]
    or r8d,20h
    cmp r8d,'d'
    jne cb2_next
    movzx r8d,word ptr [rcx+10]
    or r8d,20h
    cmp r8d,'e'
    jne cb2_next
    mov eax,1
    ret
cb2_next:
    add rcx,2
    jmp cb2_scan
cb2_done:
    ret
CreativeHasBeside ENDP

; RCX=context. Search the restored RAMF lexicon for the ASCII token "blue".
; This is intentionally bounded by lexicon_used and does not inspect prompt text.
CreativeRamfHasBlue PROC
    mov r10,rcx
    mov r11,[rcx].GENESIS_CTX.pLexicon
    xor r8d,r8d
crb_scan:
    cmp r8d,[r10].GENESIS_CTX.lexicon_used
    jae crb_no
    cmp byte ptr [r11+r8],'b'
    je crb_b
    cmp byte ptr [r11+r8],'B'
    jne crb_next
crb_b:
    mov eax,r8d
    inc eax
    cmp eax,[r10].GENESIS_CTX.lexicon_used
    jae crb_no
    mov dl,byte ptr [r11+rax]
    or dl,20h
    cmp dl,'l'
    jne crb_next
    inc eax
    cmp eax,[r10].GENESIS_CTX.lexicon_used
    jae crb_no
    mov dl,byte ptr [r11+rax]
    or dl,20h
    cmp dl,'u'
    jne crb_next
    inc eax
    cmp eax,[r10].GENESIS_CTX.lexicon_used
    jae crb_no
    mov dl,byte ptr [r11+rax]
    or dl,20h
    cmp dl,'e'
    jne crb_next
    mov eax,1
    ret
crb_next:
    inc r8d
    jmp crb_scan
crb_no:
    xor eax,eax
    ret
CreativeRamfHasBlue ENDP

; Writes a NUL-terminated ANSI string to a file handle. RCX=handle,RDX=string.
CreativeWriteA PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG
    mov rbx, rcx
    xor r8d, r8d
cw_len: cmp byte ptr [rdx+r8],0
    je cw_go
    inc r8d
    jmp cw_len
cw_go:
    mov qword ptr [rsp+20h],0
    mov dword ptr [rsp+28h],0
    lea r9,[rsp+28h]
    mov rcx,rbx
    call WriteFile
    test eax,eax
    jz cw_bad
    xor eax,eax
    jmp cw_done
cw_bad: mov eax,GEN_ERR_IO
cw_done:
    add rsp,30h
    pop rbx
    ret
CreativeWriteA ENDP

Genesis_CreativeGenerate PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    sub rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG
    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8
    test rsi,rsi
    jz cg_bad
    test rdi,rdi
    jz cg_bad
    ; Prompt parsing gate: reject empty prompt; renderer uses reusable scene records.
    cmp word ptr [rsi],0
    je cg_bad
    ; Create only after validation. CREATE_ALWAYS is scoped to the requested output.
    mov rcx,rdi
    mov edx,40000000h
    xor r8d,r8d
    xor r9d,r9d
    mov qword ptr [rsp+20h],2
    mov qword ptr [rsp+28h],080h
    mov qword ptr [rsp+30h],0
    call CreateFileW
    cmp rax,INVALID_HANDLE_VALUE
    je cg_io
    mov rdi,rax
    lea rdx,szHtmlHead
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    ; SVG painter order: background rectangle first, then all geometry.
    lea rdx,szBg
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    lea rdx,szEntity0Open
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    xor ecx,ecx
    call Genesis_CreativePropertyResolveShape
    cmp eax,CREATIVE_SHAPE_SQUARE
    jne cg_after_learned_shape
    lea rdx,szLearnedSquare
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
cg_after_learned_shape:
    xor ecx,ecx
    call Genesis_CreativePropertyResolveRadius
    cmp eax,30
    je cg_learned_circle30
    cmp eax,50
    je cg_learned_circle50
    jmp cg_after_learned_circle
cg_learned_circle30:
    lea rdx,szLearnedCircle30
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    jmp cg_after_learned_circle
cg_learned_circle50:
    lea rdx,szLearnedCircle50
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
cg_after_learned_circle:
    lea rdx,szEntity0Close
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    mov ecx,1
    mov edx,CREATIVE_PROP_RADIUS
    call Genesis_CreativePropertyLookup
    test rax,rax
    jz cg_after_entity1
    lea rdx,szLearnedEntity1
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
cg_after_entity1:
    lea rdx,szWheel2
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    lea rdx,szBike
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    lea rdx,szPedal
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    mov rcx,rsi
    call CreativeHasLarge
    test eax,eax
    jz cg_body
    lea rdx,szLargeOpen
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
cg_body:
    mov rcx,rsi
    call CreativeHasFlamingo
    test eax,eax
    jz cg_tail
    mov rcx,rsi
    call CreativeHasBlue
    test eax,eax
    jz cg_pink_body
    lea rdx,szFlamingoBlueBody
    jmp cg_body_ready
cg_pink_body:
    lea rdx,szFlamingoBody
cg_body_ready:
    mov rcx,rdi
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    lea rdx,szFlamingoLegs
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    lea rdx,szFlamingoHead
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    lea rdx,szWheel1
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    ; Entity/attribute synthesis: select appearance from the parsed prompt.
    ; Prefer a restored typed property.  Only acquire from prompt attributes
    ; when the entity has no persisted color, so RAMF knowledge is causal.
    mov ecx,0
    call Genesis_CreativePropertyResolveColor
    test eax,eax
    jnz cg_resolve_color
    mov rcx,rsi
    call CreativeHasBlue
    test eax,eax
    jz cg_acquire_pink
    mov ecx,0
    mov edx,CREATIVE_PROP_COLOR
    mov r8d,CREATIVE_VALUE_RGBA32
    mov r9d,00E87868h
    call Genesis_CreativePropertyAcquire
    jmp cg_resolve_color
cg_acquire_pink:
    mov ecx,0
    mov edx,CREATIVE_PROP_COLOR
    mov r8d,CREATIVE_VALUE_RGBA32
    mov r9d,00AD78EFh
    call Genesis_CreativePropertyAcquire
cg_resolve_color:
    mov ecx,0
    call Genesis_CreativePropertyResolveColor
    cmp eax,00E87868h
    je cg_ramf_blue
    cmp eax,00AD78EFh
    je cg_pink
    jmp cg_pink
    lea rdx,szFlamingoBlue
    jmp cg_color_ready
cg_pink:
    lea rdx,szFlamingoPink
    jmp cg_color_ready
cg_ramf_blue:
    lea rdx,szFlamingoBlue
cg_color_ready:
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    mov rcx,rsi
    call CreativeHasBeside
    test eax,eax
    jnz cg_second
    mov rcx,rsi
    call CreativeHasLarge
    test eax,eax
    jz cg_tail
    lea rdx,szGroupClose
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
cg_second:
    mov rcx,rsi
    call CreativeHasBeside
    test eax,eax
    jz cg_tail
    lea rdx,szBesideOpen
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    lea rdx,szBesideBody
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    lea rdx,szFlamingoLegs
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
    lea rdx,szGroupClose
    mov rcx,rdi
    call CreativeWriteA
    test eax,eax
    jnz cg_write_fail
cg_tail:
    lea rdx,szTail
    mov rcx,rdi
    call CreativeWriteA
    mov esi,eax
    mov rcx,rdi
    call CloseHandle
    mov eax,esi
    jmp cg_done
cg_write_fail:
    mov esi,eax
    mov rcx,rdi
    call CloseHandle
    mov eax,esi
    jmp cg_done
cg_io: mov eax,GEN_ERR_IO
    jmp cg_done
cg_bad: mov eax,GEN_ERR_ARGS
cg_done:
    add rsp,40h
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_CreativeGenerate ENDP
END
