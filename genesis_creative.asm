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

; ------------------------------------------------------------------------------
; Fixed-memory diagnostics (defined in genesis_main.asm)
; ------------------------------------------------------------------------------
EXTERNDEF g_DrawStage:DWORD
EXTERNDEF g_DrawContext:QWORD
EXTERNDEF g_DrawScene:QWORD
EXTERNDEF g_DrawArena:QWORD
EXTERNDEF g_DrawStack:QWORD
EXTERNDEF g_DrawResult:QWORD
EXTERNDEF AllocateArena:PROC
EXTERNDEF FreeArena:PROC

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
    sub     rsp, 28h
    .ALLOCSTACK 28h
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
    add     rsp, 28h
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
    sub     rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG

    mov     DWORD PTR [g_DrawStage], 1
    mov     QWORD PTR [g_DrawContext], rcx
    mov     QWORD PTR [g_CDEntryRsp], rsp
    lea     r11, [rsp + 68h]
    mov     QWORD PTR [g_CDEntryReturnSlot], r11
    mov     r11, QWORD PTR [rsp + 68h]
    mov     QWORD PTR [g_CDEntryReturn], r11

    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12d, r8d
    mov     r13, r9

    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szDbgDrawEntered]
    call    PrintA

    test    rbx, rbx
    jz      cd_bad_args
    test    rsi, rsi
    jz      cd_bad_args
    test    r12d, r12d
    jz      cd_bad_args

    ; Stage 0: normalize prompt
    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szDbgDrawNormalize]
    call    PrintA
    mov     rcx, rbx
    mov     rdx, rsi
    mov     r8d, r12d
    lea     r9, [rsp + 20h]
    call    Genesis_CreativeNormalizePrompt
    test    eax, eax
    jnz     cd_ret
    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szDbgDrawNormalizeDone]
    call    PrintA
    mov     DWORD PTR [g_DrawStage], 10
    mov     rcx, rbx
    lea     rdx, [szMkStage10]
    call    PrintA

    ; Stage 1: objects
    mov     rcx, rbx
    call    Genesis_CreativeParseObjects
    test    eax, eax
    jnz     cd_ret
    mov     DWORD PTR [g_DrawStage], 20
    mov     rcx, rbx
    lea     rdx, [szMkStage20]
    call    PrintA

    ; Stage 2: relationships
    mov     rcx, rbx
    call    Genesis_CreativeParseRelationships
    test    eax, eax
    jnz     cd_ret
    mov     DWORD PTR [g_DrawStage], 30
    mov     rcx, rbx
    lea     rdx, [szMkStage30]
    call    PrintA

    ; Stage 3: geometry
    mov     rcx, rbx
    call    Genesis_CreativeBuildGeometry
    test    eax, eax
    jnz     cd_ret
    mov     DWORD PTR [g_DrawStage], 40
    mov     rcx, rbx
    lea     rdx, [szMkStage40]
    call    PrintA

    ; Stage 4: spatial solve
    mov     rcx, rbx
    call    Genesis_SpatialSolve
    test    eax, eax
    jnz     cd_ret
    mov     DWORD PTR [g_DrawStage], 50
    mov     rcx, rbx
    lea     rdx, [szMkStage50]
    call    PrintA

    ; Stage 5: SVG
    mov     rcx, rbx
    call    Genesis_SvgSerialize
    test    eax, eax
    jnz     cd_ret
    mov     DWORD PTR [g_DrawStage], 60
    mov     rcx, rbx
    lea     rdx, [szMkStage60]
    call    PrintA

    ; Stage 6: animation
    mov     rcx, rbx
    call    Genesis_AnimationEmit
    test    eax, eax
    jnz     cd_ret
    mov     DWORD PTR [g_DrawStage], 70
    mov     rcx, rbx
    lea     rdx, [szMkStage70]
    call    PrintA

    ; Stage 7: HTML
    mov     rcx, rbx
    call    Genesis_HtmlAssemble
    test    eax, eax
    jnz     cd_ret
    mov     DWORD PTR [g_DrawStage], 80
    mov     rcx, rbx
    lea     rdx, [szMkStage80]
    call    PrintA

    ; Stage 8: verify
    mov     rcx, rbx
    call    Genesis_VerifyAnatomy
    test    eax, eax
    jnz     cd_ret
    mov     DWORD PTR [g_DrawStage], 90
    mov     rcx, rbx
    lea     rdx, [szMkStage90]
    call    PrintA

    ; Stage 9: emit
    mov     rcx, rbx
    mov     rdx, r13
    call    Genesis_CreativeEmitOutput
    mov     DWORD PTR [g_DrawStage], 100
    mov     rcx, rbx
    lea     rdx, [szMkStage100]
    call    PrintA

cd_ret:
    mov     DWORD PTR [rsp + 38h], eax
    mov     QWORD PTR [g_CDExitRsp], rsp
    mov     r11, QWORD PTR [rsp]
    mov     QWORD PTR [g_CDExitReturnSlot], r11
    mov     r11, QWORD PTR [rsp + 8]
    mov     QWORD PTR [g_CDExitReturn], r11
    mov     DWORD PTR [g_CDReturnStage], 110
    add     rsp, 40h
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
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    mov     edi, r8d

    mov     rcx, CR_MAX_PROMPT_BYTES
    mov     edx, PAGE_READWRITE
    push    rsi
    push    r9                     ; preserve output pointer (volatile R9)
    call    AllocateArena
    pop     r9                     ; restore output pointer
    pop     rsi
    test    rax, rax
    jz      np_oom
    mov     [rbx + CR_off_pPromptA], rax
    mov     rdi, rax
    mov     DWORD PTR [rbx + CR_off_prompt_len], 0

    xor     ecx, ecx
np_loop:
    cmp     ecx, edi
    jae     np_done
    movzx   eax, WORD PTR [rsi + rcx*2]
    add     rcx, 1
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
    jmp     np_loop

np_done:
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
    mov     rcx, [rbx + CR_off_pPromptA]
    mov     QWORD PTR [r9], rcx
    xor     eax, eax
    jmp     np_ret

np_oom:
    mov     eax, CR_ERR_OOM
np_ret:
    add     rsp, 30h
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
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, [rbx + CR_off_pPromptA]
    test    rsi, rsi
    jz      po_bad

    mov     rcx, [rbx + CR_off_hStdOut]
    lea     rdx, [szDbgPoEntered]
    call    PrintA

    mov     rcx, rsi
    lea     rdx, [szKwFlamingo]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_flamingo

    mov     rcx, rsi
    lea     rdx, [szKwBicycle]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_bicycle
    mov     rcx, rsi
    lea     rdx, [szKwBike]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_bicycle

    mov     rcx, rsi
    lea     rdx, [szKwOctopus]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_octopus

    mov     rcx, rsi
    lea     rdx, [szKwTractor]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_tractor

    mov     rcx, rsi
    lea     rdx, [szKwGiraffe]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_giraffe

    mov     rcx, rsi
    lea     rdx, [szKwSkateboard]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_skateboard

    mov     rcx, rsi
    lea     rdx, [szKwSunset]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_sunset

    jmp     po_done

po_add_flamingo:
    mov     ecx, OBJECT_FLAMINGO
    mov     edx, 0FF69B4h
    mov     r8d, 0
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_bicycle

po_add_bicycle:
    mov     ecx, OBJECT_BICYCLE
    mov     edx, 0B71C1Ch
    mov     r8d, 1
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_octopus

po_add_octopus:
    mov     ecx, OBJECT_OCTOPUS
    mov     edx, 08A2BE2h
    mov     r8d, 2
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_tractor

po_add_tractor:
    mov     ecx, OBJECT_TRACTOR
    mov     edx, 0FF4500h
    mov     r8d, 3
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_giraffe

po_add_giraffe:
    mov     ecx, OBJECT_GIRAFFE
    mov     edx, 0D2691Eh
    mov     r8d, 4
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_skateboard

po_add_skateboard:
    mov     ecx, OBJECT_SKATEBOARD
    mov     edx, 0444444h
    mov     r8d, 5
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret
    jmp     po_check_sunset

po_add_sunset:
    mov     ecx, OBJECT_SUNSET
    mov     edx, 0FF8C00h
    mov     r8d, 6
    call    Genesis_SceneAddObject
    test    eax, eax
    jnz     po_ret

po_check_bicycle:
    mov     rcx, rsi
    lea     rdx, [szKwBicycle]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_bicycle
    mov     rcx, rsi
    lea     rdx, [szKwBike]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_bicycle
    jmp     po_check_octopus

po_check_octopus:
    mov     rcx, rsi
    lea     rdx, [szKwOctopus]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_octopus
    jmp     po_check_tractor

po_check_tractor:
    mov     rcx, rsi
    lea     rdx, [szKwTractor]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_tractor
    jmp     po_check_giraffe

po_check_giraffe:
    mov     rcx, rsi
    lea     rdx, [szKwGiraffe]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_giraffe
    jmp     po_check_skateboard

po_check_skateboard:
    mov     rcx, rsi
    lea     rdx, [szKwSkateboard]
    call    Genesis_CreativeContains
    test    eax, eax
    jnz     po_add_skateboard
    jmp     po_check_sunset

po_check_sunset:
    mov     rcx, rsi
    lea     rdx, [szKwSunset]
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
    add     rsp, 20h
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
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, [rbx + CR_off_pScene]
    mov     ecx, [rbx + CR_off_scene_count]
    test    rsi, rsi
    jz      bg_bad
    test    ecx, ecx
    jz      bg_ok

    xor     r10d, r10d
bg_loop:
    cmp     r10d, ecx
    jae     bg_ok
    mov     rax, r10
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
    inc     r10d
    jmp     bg_loop

bg_ok:
    xor     eax, eax
    jmp     bg_ret

bg_bad:
    mov     eax, CR_ERR_ARGS
bg_ret:
    add     rsp, 28h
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
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, [rbx + CR_off_pHtmlBuf]
    mov     ecx, [rbx + CR_off_html_len]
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
    mov     r8d, ecx
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
    test    eax, eax
    jz      eo_io
    cmp     DWORD PTR [rsp + 28h], ecx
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
    add     rsp, 28h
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

    mov     rbx, rcx
    mov     rsi, rdx
    test    rbx, rbx
    jz      cc_false
    test    rsi, rsi
    jz      cc_true

    xor     r10d, r10d
cc_outer:
    cmp     BYTE PTR [rbx + r10], 0
    je      cc_false
    mov     rcx, rbx
    add     rcx, r10
    mov     rdx, rsi
    call    Genesis_CreativePrefixMatch
    test    eax, eax
    jnz     cc_true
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
szMkStage10    DB "STAGE_10_NORMALIZE", 13, 10, 0
szMkStage20    DB "STAGE_20_OBJECTS", 13, 10, 0
szMkStage30    DB "STAGE_30_RELATIONS", 13, 10, 0
szMkStage40    DB "STAGE_40_GEOMETRY", 13, 10, 0
szMkStage50    DB "STAGE_50_SPATIAL", 13, 10, 0
szMkStage60    DB "STAGE_60_SVG", 13, 10, 0
szMkStage70    DB "STAGE_70_ANIMATION", 13, 10, 0
szMkStage80    DB "STAGE_80_HTML", 13, 10, 0
szMkStage90    DB "STAGE_90_VERIFY", 13, 10, 0
szMkStage100   DB "STAGE_100_EMIT", 13, 10, 0
szDbgDrawEntered DB "DRAW_ENTERED", 13, 10, 0
szDbgDrawNormalize DB "DRAW_NORMALIZE", 13, 10, 0
szDbgDrawNormalizeDone DB "DRAW_NORMALIZE_DONE", 13, 10, 0
szDbgNpEntered DB "NP_ENTERED", 13, 10, 0
szDbgNpAllocOk DB "NP_ALLOC_OK", 13, 10, 0
szDbgPoEntered DB "PO_ENTERED", 13, 10, 0

; ------------------------------------------------------------------------------
; Fixed-memory entry/exit diagnostics for Genesis_CreativeDraw
; ------------------------------------------------------------------------------
ALIGN 8
g_CDEntryRsp      QWORD 0
g_CDEntryReturnSlot QWORD 0
g_CDEntryReturn   QWORD 0
g_CDExitRsp       QWORD 0
g_CDExitReturnSlot QWORD 0
g_CDExitReturn    QWORD 0
g_CDReturnStage   DWORD 0

ENDIF ; GENESIS_CREATIVE_INC

.CODE
END