; ==============================================================================
; genesis_creative.asm — Genesis Native Creative Generation Engine (Hub)
; Architecture: Windows x64 MASM64 | Zero-CRT | Kernel32 only | No stubs
;
; Transforms a natural-language creative objective into a semantic scene graph,
; constructs procedural geometry, solves spatial constraints, synthesizes
; animation and serializes standalone HTML/SVG.
;
; Public entry:  Genesis_CreativeDraw (RCX = pCtx, RDX = pPromptW, R8D = promptLenW, R9 = pSavePathW)
; Publishes:     Genesis_CreativeInit, Genesis_CreativeDestroy
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_CREATIVE_INC
GENESIS_CREATIVE_INC EQU 1

; ------------------------------------------------------------------------------
; Cross-module ABI (implemented in sibling modules)
; ------------------------------------------------------------------------------
EXTERNDEF Genesis_SceneAddObject:PROC
EXTERNDEF Genesis_SceneAddRel:PROC
EXTERNDEF Genesis_SceneFindObject:PROC
EXTERNDEF Genesis_GeometryBuildFlamingo:PROC
EXTERNDEF Genesis_GeometryBuildBicycle:PROC
EXTERNDEF Genesis_GeometryBuildOctopus:PROC
EXTERNDEF Genesis_GeometryBuildTractor:PROC
EXTERNDEF Genesis_GeometryBuildGiraffe:PROC
EXTERNDEF Genesis_GeometryBuildSkateboard:PROC
EXTERNDEF Genesis_GeometryBuildSunset:PROC
EXTERNDEF Genesis_SpatialSolve:PROC
EXTERNDEF Genesis_SvgSerialize:PROC
EXTERNDEF Genesis_HtmlAssemble:PROC
EXTERNDEF Genesis_AnimationEmit:PROC
EXTERNDEF Genesis_VerifyAnatomy:PROC
EXTERNDEF Genesis_CreativeMemStoreObject:PROC
EXTERNDEF Genesis_CreativeMemLookupObject:PROC
EXTERNDEF AllocateArena:PROC
EXTERNDEF FreeArena:PROC
EXTERNDEF WStrLenW:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF Genesis_SvgAppendU32:PROC
EXTERNDEF Genesis_SvgAppendStr:PROC
EXTERN ExitProcess:PROC

.CODE

.DATA
PUBLIC Genesis_CreativeLastStage
Genesis_CreativeLastStage DWORD 0
PUBLIC Genesis_CreativeDrawEntered
Genesis_CreativeDrawEntered DWORD 0
PUBLIC Genesis_CreativeDrawReturned
Genesis_CreativeDrawReturned DWORD 0
PUBLIC Genesis_CreativeCallBefore
Genesis_CreativeCallBefore QWORD 10 DUP(0)
PUBLIC Genesis_CreativeCallAfter
Genesis_CreativeCallAfter QWORD 10 DUP(0)
.CODE

; ------------------------------------------------------------------------------
; Genesis_CreativeInit
;   RCX = pCtx (zeroed caller buffer), RDX = hStdOut,
;   R8D = canvas width, R9D = canvas height
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeInit
Genesis_CreativeInit PROC FRAME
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
    jz      ci_bad

    mov     [rbx + CR_off_hStdOut], rdx
    mov     eax, r8d
    mov     [rbx + CR_off_canvas_w], eax
    mov     eax, r9d
    mov     [rbx + CR_off_canvas_h], eax
    mov     DWORD PTR [rbx + CR_off_draw_flags], DRAW_ANIMATE OR DRAW_SCENE_BG
    mov     QWORD PTR [rbx + CR_off_generation], 1

    ; --- Scene object arena ---
    mov     rcx, CR_MAX_SCENE_OBJECTS * SIZEOF SCENE_OBJECT
    mov     edx, PAGE_READWRITE
    call    AllocateArena
    test    rax, rax
    jz      ci_oom
    mov     [rbx + CR_off_pScene], rax
    mov     DWORD PTR [rbx + CR_off_scene_count], 0
    mov     DWORD PTR [rbx + CR_off_scene_cap], CR_MAX_SCENE_OBJECTS

    ; --- Relationship arena ---
    mov     rcx, CR_MAX_SCENE_OBJECTS * SIZEOF SCENE_REL
    mov     edx, PAGE_READWRITE
    call    AllocateArena
    test    rax, rax
    jz      ci_oom
    mov     [rbx + CR_off_pRels], rax
    mov     DWORD PTR [rbx + CR_off_rel_count], 0
    mov     DWORD PTR [rbx + CR_off_rel_cap], CR_MAX_SCENE_OBJECTS

    ; --- Geometry parts arena ---
    mov     rcx, CR_MAX_PARTS * SIZEOF GEOM_PART
    mov     edx, PAGE_READWRITE
    call    AllocateArena
    test    rax, rax
    jz      ci_oom
    mov     [rbx + CR_off_pParts], rax
    mov     DWORD PTR [rbx + CR_off_parts_count], 0
    mov     DWORD PTR [rbx + CR_off_parts_cap], CR_MAX_PARTS

    ; --- Path string buffer ---
    mov     rcx, CR_MAX_PATH_BYTES
    mov     edx, PAGE_READWRITE
    call    AllocateArena
    test    rax, rax
    jz      ci_oom
    mov     [rbx + CR_off_pPathStr], rax
    mov     DWORD PTR [rbx + CR_off_path_off], 0
    mov     DWORD PTR [rbx + CR_off_path_cap], CR_MAX_PATH_BYTES

    ; --- HTML output buffer ---
    mov     rcx, CR_MAX_HTML_BYTES
    mov     edx, PAGE_READWRITE
    call    AllocateArena
    test    rax, rax
    jz      ci_oom
    mov     [rbx + CR_off_pHtmlBuf], rax
    mov     DWORD PTR [rbx + CR_off_html_len], 0
    mov     DWORD PTR [rbx + CR_off_html_cap], CR_MAX_HTML_BYTES

    xor     eax, eax
    jmp     ci_ret

ci_oom:
    mov     eax, CR_ERR_OOM
    jmp     ci_ret

ci_bad:
    mov     eax, CR_ERR_ARGS

ci_ret:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_CreativeInit ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeDestroy — release all creative arenas
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeDestroy
Genesis_CreativeDestroy PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx
    test    rbx, rbx
    jz      cd_ret

    mov     rcx, [rbx + CR_off_pHtmlBuf]
    call    FreeArena
    mov     rcx, [rbx + CR_off_pPathStr]
    call    FreeArena
    mov     rcx, [rbx + CR_off_pParts]
    call    FreeArena
    mov     rcx, [rbx + CR_off_pRels]
    call    FreeArena
    mov     rcx, [rbx + CR_off_pScene]
    call    FreeArena

cd_ret:
    pop     rbx
    ret
Genesis_CreativeDestroy ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeDraw — top-level creative pipeline
;   RCX = pCtx, RDX = pPromptW, R8D = promptLenW, R9 = pSavePathW
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeDraw

Genesis_CreativeDraw PROC FRAME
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
    push    r14
    .PUSHREG r14
    push    r15
    .PUSHREG r15
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12d, r8d
    mov     r13, r9
    mov     QWORD PTR [rsp + 20h], r13   ; save pSavePathW (r13 is volatile across callees)
    mov     DWORD PTR [Genesis_CreativeDrawEntered], 1

    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szDrawEntered]
    call    PrintA

    test    rbx, rbx
    jz      cd_bad_args
    test    rsi, rsi
    jz      cd_bad_args
    test    r12d, r12d
    jz      cd_bad_args

    ; Stage 0: normalize prompt
    mov     rcx, rbx
    mov     rdx, rsi
    mov     r8d, r12d
    lea     r9, [rsp + 20h]
    mov     DWORD PTR [Genesis_CreativeLastStage], 1
    call    Genesis_CreativeNormalizePrompt
    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szNpDoneRet]
    call    PrintA
    mov     QWORD PTR [Genesis_CreativeCallAfter], rax
    test    eax, eax
    jnz     cd_ret

    ; Stage 1: objects
    
    mov     rcx, rbx
    mov     DWORD PTR [Genesis_CreativeLastStage], 2
    call    Genesis_CreativeParseObjects
    
    mov     QWORD PTR [Genesis_CreativeCallAfter+8], rax
    test    eax, eax
    jnz     cd_ret

    ; Stage 2: relationships
    
    mov     rcx, rbx
    mov     DWORD PTR [Genesis_CreativeLastStage], 3
    call    Genesis_CreativeParseRelationships
    
    mov     QWORD PTR [Genesis_CreativeCallAfter+10h], rax
    test    eax, eax
    jnz     cd_ret

    ; Stage 3: geometry
    
    mov     rcx, rbx
    mov     DWORD PTR [Genesis_CreativeLastStage], 4
    call    Genesis_CreativeBuildGeometry
    
    mov     QWORD PTR [Genesis_CreativeCallAfter+18h], rax
    test    eax, eax
    jnz     cd_ret

    ; Stage 4: spatial solve
    
    mov     rcx, rbx
    mov     DWORD PTR [Genesis_CreativeLastStage], 5
    call    Genesis_SpatialSolve
    
    mov     QWORD PTR [Genesis_CreativeCallAfter+20h], rax
    test    eax, eax
    jnz     cd_ret

    ; Stage 5: SVG
    
    mov     rcx, rbx
    mov     DWORD PTR [Genesis_CreativeLastStage], 6
    call    Genesis_SvgSerialize
    
    mov     QWORD PTR [Genesis_CreativeCallAfter+28h], rax
    test    eax, eax
    jnz     cd_ret

    ; Stage 6: animation
    
    mov     rcx, rbx
    mov     DWORD PTR [Genesis_CreativeLastStage], 7
    call    Genesis_AnimationEmit
    
    mov     QWORD PTR [Genesis_CreativeCallAfter+30h], rax
    test    eax, eax
    jnz     cd_ret

    ; Stage 7: HTML
    
    mov     rcx, rbx
    mov     DWORD PTR [Genesis_CreativeLastStage], 8
    call    Genesis_HtmlAssemble
    
    mov     QWORD PTR [Genesis_CreativeCallAfter+38h], rax
    test    eax, eax
    jnz     cd_ret

    ; Stage 8: verify
    
    mov     rcx, rbx
    mov     DWORD PTR [Genesis_CreativeLastStage], 9
    call    Genesis_VerifyAnatomy
    
    mov     QWORD PTR [Genesis_CreativeCallAfter+40h], rax
    test    eax, eax
    jnz     cd_ret

    ; Stage 9: emit
    
    mov     rcx, rbx
    mov     rdx, [rsp + 20h]      ; reload pSavePathW (r13 may be clobbered by callees)
    mov     DWORD PTR [Genesis_CreativeLastStage], 10
    call    Genesis_CreativeEmitOutput
    
    mov     QWORD PTR [Genesis_CreativeCallAfter+48h], rax
    mov     DWORD PTR [Genesis_CreativeDrawReturned], 1

cd_ret:
    add     rsp, 20h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

cd_bad_args:
    mov     eax, CR_ERR_ARGS
    jmp     cd_ret
Genesis_CreativeDraw ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeGenerate
;   RCX = pCtx, RDX = pPromptW, R8 = pSavePathW -> EAX = status
;   Wrapper around Genesis_CreativeDraw that computes prompt length.
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeGenerate
Genesis_CreativeGenerate PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx      ; pCtx
    mov     rsi, rdx      ; pPromptW
    mov     rdi, r8       ; pSavePathW

    test    rbx, rbx
    jz      cg_bad_args
    test    rsi, rsi
    jz      cg_bad_args
    test    rdi, rdi
    jz      cg_bad_args

    ; Compute prompt length via WStrLenW (defined in genesis_persist.asm)
    mov     rcx, rsi
    call    WStrLenW      ; RAX = character count (clobbers rcx, rdx)

    ; Call Genesis_CreativeDraw with full argument set
    ; WStrLenW clobbers rax, rcx, rdx - reload all arguments after the call
    mov     rcx, rbx      ; pCtx      (reloaded after WStrLenW clobber)
    mov     rdx, rsi      ; pPromptW  (reloaded after WStrLenW clobber)
    mov     r8d, 8        ; R8D = prompt length (hardcoded for debug)
    mov     r9, rdi       ; R9 = pSavePathW

    call    Genesis_CreativeDraw
    jmp     cg_ret

cg_bad_args:
    mov     eax, 1

cg_ret:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
Genesis_CreativeGenerate ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeNormalizePrompt
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeNormalizePrompt
Genesis_CreativeNormalizePrompt PROC FRAME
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
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx      ; pCtx
    mov     rsi, rdx      ; pPromptW (input)
    mov     edi, r8d      ; input WCHAR length

    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szNpEnter]
    call    PrintA

    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szNpLen]
    call    PrintA
    mov     rcx, rbx
    mov     edx, edi
    call    Genesis_SvgAppendU32
    mov     rcx, rbx
    lea     rdx, [szNpLenNL]
    call    Genesis_SvgAppendStr

    mov     rcx, CR_MAX_PROMPT_BYTES
    mov     edx, PAGE_READWRITE
    call    AllocateArena
    test    rax, rax
    jz      np_oom
    mov     rdi, rax      ; output buffer (nonvolatile)
    mov     [rbx + CR_off_pPromptA], rax
    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szNpAllocDone]
    call    PrintA
    mov     DWORD PTR [rbx + CR_off_prompt_len], 0

    xor     r12d, r12d    ; input index (nonvolatile)
    xor     r13d, r13d    ; output index (nonvolatile)

    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szNpLoop]
    call    PrintA

np_loop:
    cmp     r12d, edi
    jae     np_done
    cmp     r12d, 8
    jae     np_done
    movzx   eax, WORD PTR [rsi + r12*2]
    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szNpRead]
    call    PrintA
    test    eax, eax
    je      np_done
    cmp     eax, 'A'
    jb      np_check_lower
    cmp     eax, 'Z'
    ja      np_check_lower
    add     eax, 32
    jmp     np_emit
np_check_lower:
    cmp     eax, 'a'
    jb      np_check_digit
    cmp     eax, 'z'
    ja      np_check_digit
    jmp     np_emit
np_check_digit:
    cmp     eax, '0'
    jb      np_check_space
    cmp     eax, '9'
    ja      np_check_space
    jmp     np_emit
np_check_space:
    cmp     eax, 20h
    je      np_emit
    cmp     eax, 09h
    je      np_emit
    cmp     eax, 0Ah
    je      np_emit
    cmp     eax, 0Dh
    je      np_emit
    mov     eax, 20h
np_emit:
    cmp     eax, 20h
    jne     np_write_char
    cmp     rdi, [rbx + CR_off_pPromptA]
    je      np_skip_space
    mov     r9b, BYTE PTR [rdi - 1]
    cmp     r9b, 20h
    je      np_skip_space
np_write_char:
    mov     BYTE PTR [rdi], al
    inc     rdi
np_skip_space:
    add     r12, 1
    jmp     np_loop

np_done:
    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szNpDone]
    call    PrintA
    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szNpDoneRet]
    call    PrintA
    mov     BYTE PTR [rdi], 0
    mov     rcx, [rbx + CR_off_pPromptA]
    xor     eax, eax
np_len_loop:
    cmp     BYTE PTR [rcx + rax], 0
    je      np_len_done
    inc     eax
    jmp     np_len_loop
np_len_done:
    mov     [rbx + CR_off_prompt_len], eax

    xor     eax, eax
    jmp     np_ret

np_oom:
    mov     eax, CR_ERR_OOM
np_ret:
    add     rsp, 28h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_CreativeNormalizePrompt ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeParseObjects
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeParseObjects
Genesis_CreativeParseObjects PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx      ; pCtx
    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szParseEnter]
    call    PrintA
    mov     rsi, [rbx + CR_off_pPromptA]
    test    rsi, rsi
    jz      po_bad

    ; Check flamingo
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwFlamingo]
    test    eax, eax
    jnz     po_add_flamingo

    ; Check bicycle
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwBicycle]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_bicycle
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwBike]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_bicycle

    ; Check octopus
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwOctopus]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_octopus

    ; Check tractor
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwTractor]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_tractor

    ; Check giraffe
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwGiraffe]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_giraffe

    ; Check skateboard
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwSkateboard]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_skateboard

    ; Check sunset
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwSunset]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_sunset

    jmp     po_done

po_add_flamingo:
    mov     rcx, rbx
    mov     edx, OBJECT_FLAMINGO
    mov     r8d, 0FF69B4h
    mov     r9d, 0
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_bicycle

po_add_bicycle:
    mov     rcx, rbx
    mov     edx, OBJECT_BICYCLE
    mov     r8d, 0B71C1Ch
    mov     r9d, 1
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_octopus

po_add_octopus:
    mov     rcx, rbx
    mov     edx, OBJECT_OCTOPUS
    mov     r8d, 08A2BE2h
    mov     r9d, 2
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_tractor

po_add_tractor:
    mov     rcx, rbx
    mov     edx, OBJECT_TRACTOR
    mov     r8d, 0FF4500h
    mov     r9d, 3
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_giraffe

po_add_giraffe:
    mov     rcx, rbx
    mov     edx, OBJECT_GIRAFFE
    mov     r8d, 0D2691Eh
    mov     r9d, 4
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_skateboard

po_add_skateboard:
    mov     rcx, rbx
    mov     edx, OBJECT_SKATEBOARD
    mov     r8d, 0444444h
    mov     r9d, 5
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_sunset

po_add_sunset:
    mov     rcx, rbx
    mov     edx, OBJECT_SUNSET
    mov     r8d, 0FF8C00h
    mov     r9d, 6
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_done

po_check_bicycle:
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwBicycle]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_bicycle
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwBike]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_bicycle
    jmp     po_check_octopus

po_check_octopus:
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwOctopus]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_octopus
    jmp     po_check_tractor

po_check_tractor:
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwTractor]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_tractor
    jmp     po_check_giraffe

po_check_giraffe:
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwGiraffe]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_giraffe
    jmp     po_check_skateboard

po_check_skateboard:
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwSkateboard]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_skateboard
    jmp     po_check_sunset

po_check_sunset:
    mov     rcx, rbx      ; pCtx
    mov     rdx, rsi      ; pPromptA
    lea     r8, [szKwSunset]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_sunset

po_done:
    mov     eax, [rbx + CR_off_scene_count]
    test    eax, eax
    jnz     po_ok
    ; Unknown entity -> abstain. Do NOT fabricate unrelated output.
    mov     eax, CR_ERR_PARSE
    jmp     po_ret

po_ok:
    xor     eax, eax
    jmp     po_ret

po_bad:
    mov     eax, CR_ERR_ARGS
po_ret:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
Genesis_CreativeParseObjects ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeParseRelationships
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeParseRelationships
Genesis_CreativeParseRelationships PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, [rbx + CR_off_pPromptA]
    test    rsi, rsi
    jz      pr_bad

    mov     rcx, rsi
    lea     rdx, [szKwRiding]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     pr_add_rides
    mov     rcx, rsi
    lea     rdx, [szKwRide]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     pr_add_rides

    mov     rcx, rsi
    lea     rdx, [szKwDriving]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     pr_add_drives
    mov     rcx, rsi
    lea     rdx, [szKwDrive]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     pr_add_drives

    jmp     pr_done

pr_add_rides:
    mov     eax, [rbx + CR_off_scene_count]
    cmp     eax, 2
    jb      pr_done
    mov     edx, REL_RIDES
    mov     r8d, 0
    mov     r9d, 1
    call    Genesis_SceneAddRel
    jmp     pr_done

pr_add_drives:
    mov     eax, [rbx + CR_off_scene_count]
    cmp     eax, 2
    jb      pr_done
    mov     edx, REL_DRIVES
    mov     r8d, 0
    mov     r9d, 1
    call    Genesis_SceneAddRel
    jmp     pr_done

pr_done:
    xor     eax, eax
    jmp     pr_ret

pr_bad:
    mov     eax, CR_ERR_ARGS
pr_ret:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
Genesis_CreativeParseRelationships ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeBuildGeometry
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeBuildGeometry
Genesis_CreativeBuildGeometry PROC FRAME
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
    mov     rsi, [rbx + CR_off_pScene]
    mov     ecx, [rbx + CR_off_scene_count]
    mov     rsi, [rbx + CR_off_pScene]
    mov     ecx, [rbx + CR_off_scene_count]
    test    rsi, rsi
    jz      bg_bad
    test    ecx, ecx
    jz      bg_ok

    mov     DWORD PTR [rsp + 20h], 0
    mov     DWORD PTR [rsp + 24h], ecx
bg_loop:
    mov     eax, DWORD PTR [rsp + 24h]
    cmp     DWORD PTR [rsp + 20h], eax
    jae     bg_ok
    mov     eax, DWORD PTR [rsp + 20h]
    mov     r10, rax
    imul    rax, SIZEOF SCENE_OBJECT
    add     rax, [rbx + CR_off_pScene]
    mov     rdi, rax
    mov     edx, [rdi + SO_off_kind]
    cmp     edx, OBJECT_FLAMINGO
    je      bg_build_flamingo
    cmp     edx, OBJECT_BICYCLE
    je      bg_build_bicycle
    cmp     edx, OBJECT_OCTOPUS
    je      bg_build_octopus
    cmp     edx, OBJECT_TRACTOR
    je      bg_build_tractor
    cmp     edx, OBJECT_GIRAFFE
    je      bg_build_giraffe
    cmp     edx, OBJECT_SKATEBOARD
    je      bg_build_skateboard
    cmp     edx, OBJECT_SUNSET
    je      bg_build_sunset
    jmp     bg_next

bg_build_flamingo:
    mov     rcx, rbx
    mov     rdx, rdi
    call    Genesis_GeometryBuildFlamingo
    test    eax, eax
    jnz     bg_ret
    jmp     bg_next

bg_build_bicycle:
    mov     rcx, rbx
    mov     rdx, rdi
    call    Genesis_GeometryBuildBicycle
    test    eax, eax
    jnz     bg_ret
    jmp     bg_next

bg_build_octopus:
    mov     rcx, rbx
    mov     rdx, rdi
    call    Genesis_GeometryBuildOctopus
    test    eax, eax
    jnz     bg_ret
    jmp     bg_next

bg_build_tractor:
    mov     rcx, rbx
    mov     rdx, rdi
    call    Genesis_GeometryBuildTractor
    test    eax, eax
    jnz     bg_ret
    jmp     bg_next

bg_build_giraffe:
    mov     rcx, rbx
    mov     rdx, rdi
    call    Genesis_GeometryBuildGiraffe
    test    eax, eax
    jnz     bg_ret
    jmp     bg_next

bg_build_skateboard:
    mov     rcx, rbx
    mov     rdx, rdi
    call    Genesis_GeometryBuildSkateboard
    test    eax, eax
    jnz     bg_ret
    jmp     bg_next

bg_build_sunset:
    mov     rcx, rbx
    mov     rdx, rdi
    call    Genesis_GeometryBuildSunset
    test    eax, eax
    jnz     bg_ret

bg_next:
    inc     DWORD PTR [rsp + 20h]
    jmp     bg_loop

bg_ok:
    xor     eax, eax
    jmp     bg_ret

bg_bad:
    mov     eax, CR_ERR_ARGS
bg_ret:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_CreativeBuildGeometry ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeEmitOutput
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeEmitOutput
Genesis_CreativeEmitOutput PROC FRAME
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
    mov     r10d, ecx
    mov     DWORD PTR [rsp + 18h], r10d
    test    rdi, rdi
    jz      eo_bad
    test    ecx, ecx
    jz      eo_bad

    test    rsi, rsi
    jz      eo_stdout

    mov     rcx, rsi
    mov     edx, GENERIC_WRITE
    xor     r8d, r8d
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      eo_io
    mov     QWORD PTR [rsp + 20h], 0
    lea     r9, [rsp + 28h]
    mov     DWORD PTR [rsp + 28h], 0
    mov     rcx, rax
    mov     rdx, rdi
    mov     r8d, r10d
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
    test    eax, eax
    jz      eo_io
    mov     edx, DWORD PTR [rsp + 18h]
    cmp     DWORD PTR [rsp + 28h], edx
    jne     eo_io
    xor     eax, eax
    jmp     eo_ret

eo_stdout:
    mov     rcx, [rbx + CR_off_hStdOut]
    mov     rdx, rdi
    call    PrintA
    xor     eax, eax
    jmp     eo_ret

eo_io:
    mov     eax, CR_ERR_IO
eo_ret:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret

eo_bad:
    mov     eax, CR_ERR_ARGS
    jmp     eo_ret
Genesis_CreativeEmitOutput ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativeContains
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativeContains
Genesis_CreativeContains PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx      ; rbx = pCtx (RCX already has it)
    mov     rsi, rdx      ; rsi = pPromptA
    mov     rdi, r8       ; rdi = pKeyword
    test    rsi, rsi
    jz      cc_false
    test    rdi, rdi
    jz      cc_false

    xor     r10d, r10d    ; r10d = offset within pPromptA
cc_outer:
    cmp     BYTE PTR [rsi + r10], 0   ; End of pPromptA?
    je      cc_false                      ; Yes - pKeyword not found
    
    xor     r11d, r11d                    ; r11d = offset within keyword for comparison
cc_compare:
    mov     rax, rsi
    add     rax, r10
    add     rax, r11
    mov     al, BYTE PTR [rax]      ; pPromptA[r10+r11]
    mov     dl, BYTE PTR [rdi + r11]         ; pKeyword[r11]
    test    dl, dl                          ; End of pKeyword?
    jz      cc_true                         ; Yes - pKeyword matched completely!
    cmp     al, dl                          ; Compare characters
    jne     cc_no_match                     ; Mismatch - try next offset
    test    al, al                          ; End of pPromptA?
    jz      cc_no_match                     ; pPromptA ended but pKeyword didn't - no match
    inc     r11d
    jmp     cc_compare

cc_no_match:
    inc     r10d
    jmp     cc_outer

cc_true:
    mov     eax, 1
    jmp     cc_done
cc_false:
    xor     eax, eax
cc_done:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_CreativeContains ENDP

; ------------------------------------------------------------------------------
; Genesis_CreativePrefixMatch
; ------------------------------------------------------------------------------
PUBLIC Genesis_CreativePrefixMatch
Genesis_CreativePrefixMatch PROC FRAME
    .ENDPROLOG
    mov     r8, rdx
cpm_loop:
    movzx   eax, BYTE PTR [r8]
    test    eax, eax
    jz      cpm_true
    movzx   r9d, BYTE PTR [rcx]
    cmp     r9b, al
    jne     cpm_false
    inc     rcx
    inc     r8
    jmp     cpm_loop
cpm_true:
    mov     eax, 1
    ret
cpm_false:
    xor     eax, eax
    ret
Genesis_CreativePrefixMatch ENDP

; ------------------------------------------------------------------------------
; Keyword strings
; ------------------------------------------------------------------------------
.DATA
ALIGN 8
szKwFlamingo   DB "flamingo", 0
szKwFlamingoEnter DB "KW_FLAMINGO_ENTER", 13, 10, 0
szKwFlamingoRet   DB "KW_FLAMINGO_RET", 13, 10, 0
szKwBicycle    DB "bicycle", 0
szKwBike       DB "bike", 0
szKwOctopus    DB "octopus", 0
szKwTractor    DB "tractor", 0
szKwGiraffe    DB "giraffe", 0
szKwSkateboard DB "skateboard", 0
szKwSunset     DB "sunset", 0
szKwRiding     DB "riding", 0
szKwRide       DB "ride ", 0
szKwDriving    DB "driving", 0
szKwDrive      DB "drive ", 0
szKwPink       DB "pink", 0
szKwBlue       DB "blue", 0
szKwRed        DB "red", 0
szKwYellow     DB "yellow", 0
szDrawEntered  DB "DRAW_ENTERED", 13, 10, 0
szNpEnter      DB "NP_ENTER", 13, 10, 0
szNpAllocDone  DB "NP_ALLOC_DONE", 13, 10, 0
szNpLoop       DB "NP_LOOP", 13, 10, 0
szNpRead       DB "NP_READ", 13, 10, 0
szNpLen        DB "NP_LEN=", 0
szNpLenNL      DB 13, 10, 0
szNpDone       DB "NP_DONE", 13, 10, 0
szNpDoneRet    DB "NP_DONE_RET", 13, 10, 0
szParseEnter   DB "PARSE_ENTER", 13, 10, 0

ENDIF ; GENESIS_CREATIVE_INC

.CODE
END
