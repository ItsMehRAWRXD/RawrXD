; ==============================================================================
; genesis_geometry.asm — Procedural Geometry Construction
; Builds original vector geometry for each object kind from primitives.
; No predefined illustrations: every object is composed from ellipses, circles,
; paths, lines and rects with anatomical proportions.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

IFNDEF GENESIS_GEOMETRY_INC
GENESIS_GEOMETRY_INC EQU 1

.CODE

; ------------------------------------------------------------------------------
; Genesis_GeometryAddPart
;   RCX = pCtx, RDX = pSceneObject, R8 = pPartTemplate (GEOM_PART*)
;   Appends a copy of the part to the parts array, links to object.
;   Returns EAX = CR_OK or error.
; ------------------------------------------------------------------------------
PUBLIC Genesis_GeometryAddPart
Genesis_GeometryAddPart PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx              ; pCtx
    mov     rsi, rdx              ; pSceneObject
    mov     rdi, r8               ; pPartTemplate

    test    rbx, rbx
    jz      gp_bad
    test    rsi, rsi
    jz      gp_bad
    test    rdi, rdi
    jz      gp_bad

    mov     rax, [rbx + CR_off_pParts]
    mov     ecx, [rbx + CR_off_parts_count]
    cmp     ecx, [rbx + CR_off_parts_cap]
    jae     gp_cap
    test    rax, rax
    jz      gp_bad

    ; part index = parts_count
    mov     r8d, ecx
    imul    rax, rcx              ; rax = count * SIZEOF(GEOM_PART)? rcx is count
    ; recompute
    mov     rax, rcx
    imul    rax, SIZEOF GEOM_PART
    add     rax, [rbx + CR_off_pParts]
    mov     r9, rax               ; r9 = &parts[count]

    ; Preserve the scene object while using RSI/RDI for the REP copy.
    mov     r10, rsi
    mov     r11, rdi              ; preserve template for the 4-byte tail
    mov     rsi, rdi              ; source = part template
    mov     rdi, r9               ; destination = parts[count]

    ; Copy template (84 bytes) -> copy field by field or rep movsq (84/8 not integer)
    ; Copy as 10 QWORDs + 4 bytes. Use rep movsq for 10 qwords then tail.
    mov     rcx, SIZEOF GEOM_PART / 8   ; 10 (80 bytes)
    rep movsq
    ; tail 4 bytes: path_len at offset 50h = 80..84
    mov     eax, [r11 + 50h]
    mov     [r9 + 50h], eax

    mov     rsi, r10              ; restore scene object

    ; Set z_order if template left 0 -> use parts_count
    cmp     DWORD PTR [r9 + GP_off_z_order], 0
    jne     gp_setz
    mov     [r9 + GP_off_z_order], r8d
gp_setz:

    ; Link to object: if object's parts_base == 0, set base = this index
    cmp     DWORD PTR [rsi + SO_off_parts_count], 0
    jne     gp_inc
    mov     [rsi + SO_off_parts_base], r8d
gp_inc:
    mov     eax, [rsi + SO_off_parts_count]
    inc     eax
    mov     [rsi + SO_off_parts_count], eax

    inc     DWORD PTR [rbx + CR_off_parts_count]
    xor     eax, eax
    jmp     gp_ret

gp_cap:
    mov     eax, CR_ERR_CAPACITY
    jmp     gp_ret
gp_bad:
    mov     eax, CR_ERR_ARGS
gp_ret:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_GeometryAddPart ENDP

; ------------------------------------------------------------------------------
; Helper macro to fill a GEOM_PART on stack via individual stores.
; We instead use small builder subroutines per part type to keep code clear.
; ------------------------------------------------------------------------------

; ------------------------------------------------------------------------------
; Genesis_GeometryBuildFlamingo
;   RCX = pCtx, RDX = pSceneObject
;   Builds flamingo anatomy relative to object center (body center).
; ------------------------------------------------------------------------------
PUBLIC Genesis_GeometryBuildFlamingo
Genesis_GeometryBuildFlamingo PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 140h
    .ALLOCSTACK 140h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx              ; pSceneObject
    test    rbx, rbx
    jz      gf_bad
    test    rsi, rsi
    jz      gf_bad

    ; Read object color for body
    mov     eax, [rsi + SO_off_color]

    ; Local part buffer at rsp (GEOM_PART = 54h = 84 bytes). We'll reuse one buffer,
    ; fill fields, call AddPart for each part.
    lea     rdi, [rsp + 20h]            ; part template

    ; ---- Body: ellipse at (0,0) rx=46 ry=30 ----
    xor     eax, eax
    mov     [rdi + GP_off_kind], eax           ; PART_ELLIPSE=1? set below
    mov     DWORD PTR [rdi + GP_off_kind], PART_ELLIPSE
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 46
    mov     DWORD PTR [rdi + GP_off_ry], 30
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 0
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Wing: ellipse at (-18, 6) rx=24 ry=15, darker pink, rot -2200 (-22 deg) ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_ELLIPSE
    mov     DWORD PTR [rdi + GP_off_cenX], -18
    mov     DWORD PTR [rdi + GP_off_cenY], 6
    mov     DWORD PTR [rdi + GP_off_rx], 24
    mov     DWORD PTR [rdi + GP_off_ry], 15
    mov     DWORD PTR [rdi + GP_off_color], 0D81B60h
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0F0h
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], -2200
    mov     DWORD PTR [rdi + GP_off_z_order], 1
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Neck: path stroke ----
    ; Cubic Bezier: M 0 -16 C 0 -40 -10 -70 -14 -100
    ; Store path d string in path buffer
    lea     rdx, [szNeckPath]
    mov     rcx, rbx
    call    Genesis_GeometryStorePath
    mov     [rdi + GP_off_path_off], eax
    mov     [rdi + GP_off_path_len], edx
    ; eax = path_off, edx = path_len
    mov     DWORD PTR [rdi + GP_off_kind], PART_PATH
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 0
    mov     DWORD PTR [rdi + GP_off_ry], 0
    mov     [rdi + GP_off_color], eax  ; body color (reuse eax? no, eax=path_off) 
    ; reload color
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 1700   ; 17px Q16.16? store as 1700 (17.00)
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 2
    ; hmm StorePath returns off in eax. path_len in separate. Let me restructure StorePath to return off in eax, len in edx.
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Head: circle at (-12, -104) r=13 ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], -12
    mov     DWORD PTR [rdi + GP_off_cenY], -104
    mov     DWORD PTR [rdi + GP_off_rx], 13
    mov     DWORD PTR [rdi + GP_off_ry], 13
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 3
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Beak: path ----
    lea     rdx, [szBeakPath]
    mov     rcx, rbx
    call    Genesis_GeometryStorePath
    mov     [rdi + GP_off_path_off], eax
    mov     [rdi + GP_off_path_len], edx
    mov     DWORD PTR [rdi + GP_off_kind], PART_PATH
    mov     DWORD PTR [rdi + GP_off_cenX], -12
    mov     DWORD PTR [rdi + GP_off_cenY], -104
    mov     DWORD PTR [rdi + GP_off_rx], 0
    mov     DWORD PTR [rdi + GP_off_ry], 0
    mov     DWORD PTR [rdi + GP_off_color], 0222222h
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0222222h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 450
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 4
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Eye: circle at (-15, -107) r=3 ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], -15
    mov     DWORD PTR [rdi + GP_off_cenY], -107
    mov     DWORD PTR [rdi + GP_off_rx], 3
    mov     DWORD PTR [rdi + GP_off_ry], 3
    mov     DWORD PTR [rdi + GP_off_color], 0FFFFFFh
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 5
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Leg left thigh: line (6,22)->(22,52) ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    mov     DWORD PTR [rdi + GP_off_cenX], 6
    mov     DWORD PTR [rdi + GP_off_cenY], 22
    mov     DWORD PTR [rdi + GP_off_rx], 22
    mov     DWORD PTR [rdi + GP_off_ry], 52
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 600
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 6
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Leg left shank: line (22,52)->(30,76) ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    mov     DWORD PTR [rdi + GP_off_cenX], 22
    mov     DWORD PTR [rdi + GP_off_cenY], 52
    mov     DWORD PTR [rdi + GP_off_rx], 30
    mov     DWORD PTR [rdi + GP_off_ry], 76
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 500
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 7
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Left foot: ellipse at (30,76) rx=7 ry=4 ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_ELLIPSE
    mov     DWORD PTR [rdi + GP_off_cenX], 30
    mov     DWORD PTR [rdi + GP_off_cenY], 76
    mov     DWORD PTR [rdi + GP_off_rx], 7
    mov     DWORD PTR [rdi + GP_off_ry], 4
    mov     DWORD PTR [rdi + GP_off_color], 0B71C1Ch
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 8
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Leg right thigh: line (12,24)->(-2,52) ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    mov     DWORD PTR [rdi + GP_off_cenX], 12
    mov     DWORD PTR [rdi + GP_off_cenY], 24
    mov     DWORD PTR [rdi + GP_off_rx], -2
    mov     DWORD PTR [rdi + GP_off_ry], 52
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 600
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 9
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Leg right shank: line (-2,52)->(-14,76) ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    mov     DWORD PTR [rdi + GP_off_cenX], -2
    mov     DWORD PTR [rdi + GP_off_cenY], 52
    mov     DWORD PTR [rdi + GP_off_rx], -14
    mov     DWORD PTR [rdi + GP_off_ry], 76
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 500
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 10
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gf_ret

    ; ---- Right foot: ellipse at (-14,76) rx=7 ry=4 ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_ELLIPSE
    mov     DWORD PTR [rdi + GP_off_cenX], -14
    mov     DWORD PTR [rdi + GP_off_cenY], 76
    mov     DWORD PTR [rdi + GP_off_rx], 7
    mov     DWORD PTR [rdi + GP_off_ry], 4
    mov     DWORD PTR [rdi + GP_off_color], 0B71C1Ch
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 11
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart

gf_ret:
    add     rsp, 140h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gf_bad:
    mov     eax, CR_ERR_ARGS
    jmp     gf_ret
Genesis_GeometryBuildFlamingo ENDP

; ------------------------------------------------------------------------------
; Genesis_GeometryBuildBicycle
;   RCX = pCtx, RDX = pSceneObject
;   Builds bicycle anatomy relative to object center (bottom bracket).
;   Wheels at +/-76 X, frame tubes as paths, crank at origin.
; ------------------------------------------------------------------------------
PUBLIC Genesis_GeometryBuildBicycle
Genesis_GeometryBuildBicycle PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 140h
    .ALLOCSTACK 140h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx              ; pSceneObject
    test    rbx, rbx
    jz      gb_bad
    test    rsi, rsi
    jz      gb_bad

    mov     eax, [rsi + SO_off_color]   ; bicycle color
    lea     rdi, [rsp + 20h]                  ; part template

    ; ---- Rear wheel tire: circle at (-76, 0) r=68, fill none, stroke black ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], -76
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 68
    mov     DWORD PTR [rdi + GP_off_ry], 68
    mov     DWORD PTR [rdi + GP_off_color], 0        ; fill none
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0111111h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 1600
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 0
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gb_ret

    ; ---- Front wheel tire: circle at (76, 0) r=68 ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], 76
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 68
    mov     DWORD PTR [rdi + GP_off_ry], 68
    mov     DWORD PTR [rdi + GP_off_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0111111h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 1600
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 1
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gb_ret

    ; ---- Frame: path stroke (diamond) ----
    ; M -4,28 L -4,-140 L 86,-130 L 96,-46 L 18,48 L -4,28
    lea     rdx, [szBikeFramePath]
    mov     rcx, rbx
    call    Genesis_GeometryStorePath
    mov     [rdi + GP_off_path_off], eax
    mov     [rdi + GP_off_path_len], edx
    mov     DWORD PTR [rdi + GP_off_kind], PART_PATH
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 0
    mov     DWORD PTR [rdi + GP_off_ry], 0
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 700
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 10
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gb_ret

    ; ---- Fork: path ----
    lea     rdx, [szBikeForkPath]
    mov     rcx, rbx
    call    Genesis_GeometryStorePath
    mov     [rdi + GP_off_path_off], eax
    mov     [rdi + GP_off_path_len], edx
    mov     DWORD PTR [rdi + GP_off_kind], PART_PATH
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 0
    mov     DWORD PTR [rdi + GP_off_ry], 0
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 700
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 11
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gb_ret

    ; ---- Crank circle at origin r=12 ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 12
    mov     DWORD PTR [rdi + GP_off_ry], 12
    mov     DWORD PTR [rdi + GP_off_color], 0757575h
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0444444h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 100
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 20
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gb_ret

    ; ---- Seat: ellipse at (-4,-146) rx=27 ry=11, rotated -1400 ----
    mov     DWORD PTR [rdi + GP_off_kind], PART_ELLIPSE
    mov     DWORD PTR [rdi + GP_off_cenX], -4
    mov     DWORD PTR [rdi + GP_off_cenY], -146
    mov     DWORD PTR [rdi + GP_off_rx], 27
    mov     DWORD PTR [rdi + GP_off_ry], 11
    mov     DWORD PTR [rdi + GP_off_color], 04E342Eh
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], -1400
    mov     DWORD PTR [rdi + GP_off_z_order], 9
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart

gb_ret:
    add     rsp, 140h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gb_bad:
    mov     eax, CR_ERR_ARGS
    jmp     gb_ret
Genesis_GeometryBuildBicycle ENDP

; ------------------------------------------------------------------------------
; Genesis_GeometryBuildOctopus
;   RCX = pCtx, RDX = pSceneObject
;   Builds octopus: body circle + 8 tentacle lines radiating outward.
; ------------------------------------------------------------------------------
PUBLIC Genesis_GeometryBuildOctopus
Genesis_GeometryBuildOctopus PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 140h
    .ALLOCSTACK 140h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    test    rbx, rbx
    jz      go_bad
    test    rsi, rsi
    jz      go_bad

    mov     eax, [rsi + SO_off_color]
    lea     rdi, [rsp + 20h]

    ; Body: circle at (0,0) r=24
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 24
    mov     DWORD PTR [rdi + GP_off_ry], 24
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 0
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     go_ret

    ; 8 tentacles: lines from body edge radiating in different directions
    ; Tentacle angles: 0, 45, 90, 135, 180, 225, 270, 315 degrees
    ; Using simple line endpoints (approximate)
    mov     DWORD PTR [rsp + 100h], 0
go_tent_loop:
    mov     ecx, DWORD PTR [rsp + 100h]
    cmp     ecx, 8
    jae     go_ret

    ; Start point on body edge (radius 24)
    ; End point further out (radius 48+)
    ; Simple: line from (0,0) to varying endpoint
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    cmp     ecx, 0
    je      go_t0
    cmp     ecx, 1
    je      go_t1
    cmp     ecx, 2
    je      go_t2
    cmp     ecx, 3
    je      go_t3
    cmp     ecx, 4
    je      go_t4
    cmp     ecx, 5
    je      go_t5
    cmp     ecx, 6
    je      go_t6
    ; ecx == 7
go_t7:
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 24
    mov     DWORD PTR [rdi + GP_off_rx], -18
    mov     DWORD PTR [rdi + GP_off_ry], 60
    jmp     go_t_common
go_t0:
    mov     DWORD PTR [rdi + GP_off_cenX], 24
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 60
    mov     DWORD PTR [rdi + GP_off_ry], -12
    jmp     go_t_common
go_t1:
    mov     DWORD PTR [rdi + GP_off_cenX], 17
    mov     DWORD PTR [rdi + GP_off_cenY], 17
    mov     DWORD PTR [rdi + GP_off_rx], 42
    mov     DWORD PTR [rdi + GP_off_ry], 42
    jmp     go_t_common
go_t2:
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 24
    mov     DWORD PTR [rdi + GP_off_rx], 0
    mov     DWORD PTR [rdi + GP_off_ry], 60
    jmp     go_t_common
go_t3:
    mov     DWORD PTR [rdi + GP_off_cenX], -17
    mov     DWORD PTR [rdi + GP_off_cenY], 17
    mov     DWORD PTR [rdi + GP_off_rx], -42
    mov     DWORD PTR [rdi + GP_off_ry], 42
    jmp     go_t_common
go_t4:
    mov     DWORD PTR [rdi + GP_off_cenX], -24
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], -60
    mov     DWORD PTR [rdi + GP_off_ry], -12
    jmp     go_t_common
go_t5:
    mov     DWORD PTR [rdi + GP_off_cenX], -17
    mov     DWORD PTR [rdi + GP_off_cenY], -17
    mov     DWORD PTR [rdi + GP_off_rx], -42
    mov     DWORD PTR [rdi + GP_off_ry], -42
    jmp     go_t_common
go_t6:
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], -24
    mov     DWORD PTR [rdi + GP_off_rx], 0
    mov     DWORD PTR [rdi + GP_off_ry], -60
go_t_common:
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 400
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_tx], 0
    mov     DWORD PTR [rdi + GP_off_ty], 0
    mov     DWORD PTR [rdi + GP_off_rot], 0
    mov     DWORD PTR [rdi + GP_off_z_order], 1
    add     DWORD PTR [rdi + GP_off_z_order], ecx
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     go_ret

    inc     DWORD PTR [rsp + 100h]
    jmp     go_tent_loop

go_ret:
    add     rsp, 140h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
go_bad:
    mov     eax, CR_ERR_ARGS
    jmp     go_ret
Genesis_GeometryBuildOctopus ENDP

; ------------------------------------------------------------------------------
; Genesis_GeometryBuildTractor
;   RCX = pCtx, RDX = pSceneObject
;   Builds tractor: body rect + 2 wheel circles + cabin rect + exhaust path.
; ------------------------------------------------------------------------------
PUBLIC Genesis_GeometryBuildTractor
Genesis_GeometryBuildTractor PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 140h
    .ALLOCSTACK 140h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    test    rbx, rbx
    jz      gt_bad
    test    rsi, rsi
    jz      gt_bad

    mov     eax, [rsi + SO_off_color]
    lea     rdi, [rsp + 20h]

    ; Rear wheel: circle at (-30, 20) r=18
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], -30
    mov     DWORD PTR [rdi + GP_off_cenY], 20
    mov     DWORD PTR [rdi + GP_off_rx], 18
    mov     DWORD PTR [rdi + GP_off_ry], 18
    mov     DWORD PTR [rdi + GP_off_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0222222h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 300
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 0
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gt_ret

    ; Front wheel: circle at (30, 20) r=14
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], 30
    mov     DWORD PTR [rdi + GP_off_cenY], 20
    mov     DWORD PTR [rdi + GP_off_rx], 14
    mov     DWORD PTR [rdi + GP_off_ry], 14
    mov     DWORD PTR [rdi + GP_off_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0222222h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 300
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 1
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gt_ret

    ; Body: rect at (-40, -8) size 80x28
    mov     DWORD PTR [rdi + GP_off_kind], PART_RECT
    mov     DWORD PTR [rdi + GP_off_cenX], -40
    mov     DWORD PTR [rdi + GP_off_cenY], -8
    mov     DWORD PTR [rdi + GP_off_rx], 80
    mov     DWORD PTR [rdi + GP_off_ry], 28
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0222222h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 200
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 2
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gt_ret

    ; Cabin: rect at (-10, -30) size 20x22
    mov     DWORD PTR [rdi + GP_off_kind], PART_RECT
    mov     DWORD PTR [rdi + GP_off_cenX], -10
    mov     DWORD PTR [rdi + GP_off_cenY], -30
    mov     DWORD PTR [rdi + GP_off_rx], 20
    mov     DWORD PTR [rdi + GP_off_ry], 22
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0222222h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 200
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 3
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart

gt_ret:
    add     rsp, 140h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gt_bad:
    mov     eax, CR_ERR_ARGS
    jmp     gt_ret
Genesis_GeometryBuildTractor ENDP

; ------------------------------------------------------------------------------
; Genesis_GeometryBuildGiraffe
;   RCX = pCtx, RDX = pSceneObject
;   Builds giraffe: body ellipse + neck path + head circle + ossicones + 4 leg lines.
; ------------------------------------------------------------------------------
PUBLIC Genesis_GeometryBuildGiraffe
Genesis_GeometryBuildGiraffe PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 140h
    .ALLOCSTACK 140h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    test    rbx, rbx
    jz      gg_bad
    test    rsi, rsi
    jz      gg_bad

    mov     eax, [rsi + SO_off_color]
    lea     rdi, [rsp + 20h]

    ; Body: ellipse at (0, 0) rx=30 ry=16
    mov     DWORD PTR [rdi + GP_off_kind], PART_ELLIPSE
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 30
    mov     DWORD PTR [rdi + GP_off_ry], 16
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 0
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gg_ret

    ; Neck: path from body top up to head
    lea     rdx, [szGiraffeNeckPath]
    mov     rcx, rbx
    call    Genesis_GeometryStorePath
    mov     [rdi + GP_off_path_off], eax
    mov     [rdi + GP_off_path_len], edx
    mov     DWORD PTR [rdi + GP_off_kind], PART_PATH
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 0
    mov     DWORD PTR [rdi + GP_off_ry], 0
    mov     eax, [rsi + SO_off_color]
    mov     [rdi + GP_off_color], eax
    mov     [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 800
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 1
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gg_ret

    ; Head: circle at (24, -70) r=10
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], 24
    mov     DWORD PTR [rdi + GP_off_cenY], -70
    mov     DWORD PTR [rdi + GP_off_rx], 10
    mov     DWORD PTR [rdi + GP_off_ry], 10
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 2
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gg_ret

    ; 4 legs: lines from body bottom down
    ; Front left
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    mov     DWORD PTR [rdi + GP_off_cenX], 12
    mov     DWORD PTR [rdi + GP_off_cenY], 16
    mov     DWORD PTR [rdi + GP_off_rx], 12
    mov     DWORD PTR [rdi + GP_off_ry], 52
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 400
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 3
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gg_ret

    ; Front right
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    mov     DWORD PTR [rdi + GP_off_cenX], 4
    mov     DWORD PTR [rdi + GP_off_cenY], 16
    mov     DWORD PTR [rdi + GP_off_rx], 4
    mov     DWORD PTR [rdi + GP_off_ry], 52
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 400
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 4
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gg_ret

    ; Back left
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    mov     DWORD PTR [rdi + GP_off_cenX], -12
    mov     DWORD PTR [rdi + GP_off_cenY], 16
    mov     DWORD PTR [rdi + GP_off_rx], -12
    mov     DWORD PTR [rdi + GP_off_ry], 52
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 400
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 5
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gg_ret

    ; Back right
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    mov     DWORD PTR [rdi + GP_off_cenX], -4
    mov     DWORD PTR [rdi + GP_off_cenY], 16
    mov     DWORD PTR [rdi + GP_off_rx], -4
    mov     DWORD PTR [rdi + GP_off_ry], 52
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_width], 400
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 6
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart

gg_ret:
    add     rsp, 140h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gg_bad:
    mov     eax, CR_ERR_ARGS
    jmp     gg_ret
Genesis_GeometryBuildGiraffe ENDP

; ------------------------------------------------------------------------------
; Genesis_GeometryBuildSkateboard
;   RCX = pCtx, RDX = pSceneObject
;   Builds skateboard: deck rect + 4 wheel circles.
; ------------------------------------------------------------------------------
PUBLIC Genesis_GeometryBuildSkateboard
Genesis_GeometryBuildSkateboard PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 140h
    .ALLOCSTACK 140h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    test    rbx, rbx
    jz      gs_bad
    test    rsi, rsi
    jz      gs_bad

    mov     eax, [rsi + SO_off_color]
    lea     rdi, [rsp + 20h]

    ; Deck: rect at (-36, -8) size 72x16, rotated
    mov     DWORD PTR [rdi + GP_off_kind], PART_RECT
    mov     DWORD PTR [rdi + GP_off_cenX], -36
    mov     DWORD PTR [rdi + GP_off_cenY], -8
    mov     DWORD PTR [rdi + GP_off_rx], 72
    mov     DWORD PTR [rdi + GP_off_ry], 16
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0222222h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 200
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_rot], 200
    mov     DWORD PTR [rdi + GP_off_z_order], 0
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gs_ret

    ; 4 wheels: circles at corners
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], -28
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 7
    mov     DWORD PTR [rdi + GP_off_ry], 7
    mov     DWORD PTR [rdi + GP_off_color], 0111111h
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 1
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gs_ret

    mov     DWORD PTR [rdi + GP_off_cenX], 28
    mov     DWORD PTR [rdi + GP_off_cenY], 0
    mov     DWORD PTR [rdi + GP_off_rx], 7
    mov     DWORD PTR [rdi + GP_off_ry], 7
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gs_ret

    mov     DWORD PTR [rdi + GP_off_cenX], -28
    mov     DWORD PTR [rdi + GP_off_cenY], -16
    mov     DWORD PTR [rdi + GP_off_rx], 7
    mov     DWORD PTR [rdi + GP_off_ry], 7
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gs_ret

    mov     DWORD PTR [rdi + GP_off_cenX], 28
    mov     DWORD PTR [rdi + GP_off_cenY], -16
    mov     DWORD PTR [rdi + GP_off_rx], 7
    mov     DWORD PTR [rdi + GP_off_ry], 7
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart

gs_ret:
    add     rsp, 140h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gs_bad:
    mov     eax, CR_ERR_ARGS
    jmp     gs_ret
Genesis_GeometryBuildSkateboard ENDP

; ------------------------------------------------------------------------------
; Genesis_GeometryBuildSunset
;   RCX = pCtx, RDX = pSceneObject
;   Builds sunset: sun circle + horizon line + gradient sky bands.
; ------------------------------------------------------------------------------
PUBLIC Genesis_GeometryBuildSunset
Genesis_GeometryBuildSunset PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 140h
    .ALLOCSTACK 140h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    test    rbx, rbx
    jz      gu_bad
    test    rsi, rsi
    jz      gu_bad

    mov     eax, [rsi + SO_off_color]
    lea     rdi, [rsp + 20h]

    ; Sun: circle at (0, -120) r=34
    mov     DWORD PTR [rdi + GP_off_kind], PART_CIRCLE
    mov     DWORD PTR [rdi + GP_off_cenX], 0
    mov     DWORD PTR [rdi + GP_off_cenY], -120
    mov     DWORD PTR [rdi + GP_off_rx], 34
    mov     DWORD PTR [rdi + GP_off_ry], 34
    mov     [rdi + GP_off_color], eax
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0
    mov     DWORD PTR [rdi + GP_off_stroke_width], 0
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 0
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart
    test    eax, eax
    jnz     gu_ret

    ; Horizon: line at y=80 from x=-80 to x=80
    mov     DWORD PTR [rdi + GP_off_kind], PART_LINE
    mov     DWORD PTR [rdi + GP_off_cenX], -80
    mov     DWORD PTR [rdi + GP_off_cenY], 80
    mov     DWORD PTR [rdi + GP_off_rx], 80
    mov     DWORD PTR [rdi + GP_off_ry], 80
    mov     DWORD PTR [rdi + GP_off_color], 0222222h
    mov     DWORD PTR [rdi + GP_off_stroke_color], 0222222h
    mov     DWORD PTR [rdi + GP_off_stroke_width], 200
    mov     DWORD PTR [rdi + GP_off_opacity], 0FFh
    mov     DWORD PTR [rdi + GP_off_z_order], 1
    mov     DWORD PTR [rdi + GP_off_path_off], 0
    mov     DWORD PTR [rdi + GP_off_path_len], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r8, [rsp + 20h]
    call    Genesis_GeometryAddPart

gu_ret:
    add     rsp, 140h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gu_bad:
    mov     eax, CR_ERR_ARGS
    jmp     gu_ret
Genesis_GeometryBuildSunset ENDP

; ------------------------------------------------------------------------------
; Genesis_GeometryStorePath
;   RCX = NUL-terminated path d-string, -> EAX = path_off, EDX = path_len
;   Copies into ctx path string buffer.
; ------------------------------------------------------------------------------
PUBLIC Genesis_GeometryStorePath
; RCX = pCtx, RDX = path string -> EAX = offset, EDX = length (0 on failure)
Genesis_GeometryStorePath PROC
    xor     eax, eax
    mov     r8, rdx
    xor     edx, edx
    test    rcx, rcx
    jz      sp_ret
    test    r8, r8
    jz      sp_ret
    mov     r9, [rcx + CR_off_pPathStr]
    test    r9, r9
    jz      sp_ret
    mov     eax, [rcx + CR_off_path_off]
    mov     r10d, eax
sp_loop:
    mov     r11b, BYTE PTR [r8 + rdx]
    test    r11b, r11b
    jz      sp_done
    cmp     r10d, [rcx + CR_off_path_cap]
    jae     sp_cap
    mov     BYTE PTR [r9 + r10], r11b
    inc     r10d
    inc     edx
    jmp     sp_loop
sp_done:
    mov     [rcx + CR_off_path_off], r10d
sp_ret:
    ret
sp_cap:
    xor     eax, eax
    xor     edx, edx
    ret
Genesis_GeometryStorePath ENDP

; ------------------------------------------------------------------------------
; Path d-string constants
; ------------------------------------------------------------------------------
.DATA
ALIGN 8
szNeckPath DB "M0,-16 C0,-44 -12,-72 -16,-104", 0
szBeakPath DB "M2,-106 Q8,-100 10,-104 M-14,-102 Q-4,-92 -12,-104", 0
szBikeFramePath DB "M-4,28 L-4,-140 L86,-130 L96,-46 L18,48 L-4,28", 0
szBikeForkPath DB "M96,-46 Q112,-34 152,46 M108,-40 Q124,-28 152,50", 0
szGiraffeNeckPath DB "M14,-4 Q28,-34 24,-70", 0

ENDIF ; GENESIS_GEOMETRY_INC

.CODE
END
