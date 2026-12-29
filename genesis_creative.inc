; ==============================================================================
; genesis_creative.inc — Shared structs, offsets, constants for creative engine
; Included by every creative module so offsets stay consistent across assemblies.
; ==============================================================================

IFNDEF GENESIS_CREATIVE_SHARED_INC
GENESIS_CREATIVE_SHARED_INC EQU 1

; ------------------------------------------------------------------------------
; Status codes
; ------------------------------------------------------------------------------
CR_OK             EQU 0
CR_ERR_ARGS       EQU 1
CR_ERR_OOM        EQU 2
CR_ERR_PARSE      EQU 3
CR_ERR_CAPACITY   EQU 4
CR_ERR_VERIFY     EQU 5
CR_ERR_IO         EQU 6

; ------------------------------------------------------------------------------
; Object kinds
; ------------------------------------------------------------------------------
OBJECT_NONE       EQU 0
OBJECT_FLAMINGO   EQU 1
OBJECT_BICYCLE    EQU 2
OBJECT_OCTOPUS    EQU 3
OBJECT_TRACTOR    EQU 4
OBJECT_GIRAFFE    EQU 5
OBJECT_SKATEBOARD EQU 6
OBJECT_SUNSET     EQU 7
OBJECT_MAX        EQU 8

; ------------------------------------------------------------------------------
; Predicates
; ------------------------------------------------------------------------------
REL_NONE_E  EQU 0
REL_RIDES   EQU 1
REL_DRIVES  EQU 2
REL_NEAR    EQU 3

; ------------------------------------------------------------------------------
; Part kinds
; ------------------------------------------------------------------------------
PART_NONE       EQU 0
PART_ELLIPSE    EQU 1
PART_CIRCLE     EQU 2
PART_PATH       EQU 3
PART_LINE       EQU 4
PART_RECT       EQU 5
PART_POLYGON    EQU 6

; ------------------------------------------------------------------------------
; Draw flags
; ------------------------------------------------------------------------------
DRAW_ANIMATE    EQU 00000001h
DRAW_SCENE_BG   EQU 00000002h

; ------------------------------------------------------------------------------
; Capacities / defaults
; ------------------------------------------------------------------------------
CR_DEFAULT_CANVAS_W   EQU 800
CR_DEFAULT_CANVAS_H   EQU 600
CR_MAX_SCENE_OBJECTS  EQU 64
CR_MAX_PARTS          EQU 512
CR_MAX_PATH_BYTES     EQU 4096
CR_MAX_HTML_BYTES     EQU 1048576
CR_MAX_PROMPT_BYTES   EQU 1024

; ------------------------------------------------------------------------------
; CREATIVE_CTX offsets (offsets into GENESIS_CTX)
; ------------------------------------------------------------------------------
CR_off_hStdOut      EQU 0A8h
CR_off_pScene       EQU 0C0h
CR_off_scene_count  EQU 0C8h
CR_off_scene_cap    EQU 0CCh
CR_off_pPromptA     EQU 0D0h
CR_off_prompt_len   EQU 0D8h
CR_off_pHtmlBuf     EQU 0E0h
CR_off_html_len     EQU 0E8h
CR_off_html_cap     EQU 0ECh
CR_off_pRels        EQU 0F0h
CR_off_rel_count    EQU 0F8h
CR_off_rel_cap      EQU 0FCh
CR_off_pParts       EQU 0100h
CR_off_parts_count  EQU 0108h
CR_off_parts_cap    EQU 010Ch
CR_off_pPathStr     EQU 0110h
CR_off_path_off     EQU 0118h
CR_off_path_cap     EQU 011Ch
CR_off_canvas_w     EQU 0120h
CR_off_canvas_h     EQU 0124h
CR_off_draw_flags   EQU 0130h
CR_off_generation   EQU 0134h
CR_off_pRowPtr      EQU 008h

; ------------------------------------------------------------------------------
; SCENE_OBJECT offsets
; ------------------------------------------------------------------------------
SO_off_object_id    EQU 00h
SO_off_kind         EQU 04h
SO_off_color        EQU 08h
SO_off_stroke_color EQU 0Ch
SO_off_stroke_width EQU 10h
SO_off_cenX         EQU 14h
SO_off_cenY         EQU 18h
SO_off_sx           EQU 1Ch
SO_off_sy           EQU 20h
SO_off_rot          EQU 24h
SO_off_parts_base   EQU 28h
SO_off_parts_count  EQU 2Ch
SO_off_x_pos        EQU 30h
SO_off_y_pos        EQU 34h
; padded size 56 (38h)

; ------------------------------------------------------------------------------
; GEOM_PART offsets
; ------------------------------------------------------------------------------
GP_off_kind         EQU 00h
GP_off_cenX         EQU 04h
GP_off_cenY         EQU 08h
GP_off_rx           EQU 0Ch
GP_off_ry           EQU 10h
GP_off_x1           EQU 14h
GP_off_y1           EQU 18h
GP_off_x2           EQU 1Ch
GP_off_y2           EQU 20h
GP_off_x3           EQU 24h
GP_off_y3           EQU 28h
GP_off_color        EQU 2Ch
GP_off_stroke_color EQU 30h
GP_off_stroke_width EQU 34h
GP_off_opacity      EQU 38h
GP_off_tx           EQU 3Ch
GP_off_ty           EQU 40h
GP_off_rot          EQU 44h
GP_off_z_order      EQU 48h
GP_off_path_off     EQU 4Ch
GP_off_path_len     EQU 50h
; padded size 84 (54h)

; ------------------------------------------------------------------------------
; SCENE_REL offsets
; ------------------------------------------------------------------------------
SR_off_subject_id   EQU 00h
SR_off_predicate    EQU 04h
SR_off_object_id    EQU 08h
; size 12 (0Ch)

; ------------------------------------------------------------------------------
; Struct definitions (compile-time templates, consistent across modules)
; ------------------------------------------------------------------------------
CREATIVE_CTX STRUCT 8
    hStdOut         DQ ?
    pScene          DQ ?
    scene_count     DD ?
    scene_cap       DD ?
    pRels           DQ ?
    rel_count       DD ?
    rel_cap         DD ?
    pParts          DQ ?
    parts_count     DD ?
    parts_cap       DD ?
    pPathStr        DQ ?
    path_off        DD ?
    path_cap        DD ?
    pHtmlBuf        DQ ?
    html_len        DD ?
    html_cap        DD ?
    pPromptA        DQ ?
    prompt_len      DD ?
    canvas_w        DD ?
    canvas_h        DD ?
    draw_flags      DD ?
    generation      DQ ?
CREATIVE_CTX ENDS

SCENE_OBJECT STRUCT 8
    object_id       DD ?
    kind            DD ?
    color           DD ?
    stroke_color    DD ?
    stroke_width    DD ?
    cenX            DD ?
    cenY            DD ?
    sx              DD ?
    sy              DD ?
    rot             DD ?
    parts_base      DD ?
    parts_count     DD ?
    x_pos           DD ?
    y_pos           DD ?
SCENE_OBJECT ENDS

GEOM_PART STRUCT 8
    kind            DD ?
    cenX            DD ?
    cenY            DD ?
    rx              DD ?
    ry              DD ?
    x1              DD ?
    y1              DD ?
    x2              DD ?
    y2              DD ?
    x3              DD ?
    y3              DD ?
    color           DD ?
    stroke_color    DD ?
    stroke_width    DD ?
    opacity         DD ?
    tx              DD ?
    ty              DD ?
    rot             DD ?
    z_order         DD ?
    path_off        DD ?
    path_len        DD ?
GEOM_PART ENDS

SCENE_REL STRUCT 8
    subject_id      DD ?
    predicate       DD ?
    object_id       DD ?
SCENE_REL ENDS

; Structure strides (assembler-derived, used for allocation arithmetic)
SCENE_OBJECT_STRIDE EQU SIZEOF SCENE_OBJECT
GEOM_PART_STRIDE    EQU SIZEOF GEOM_PART
SCENE_REL_STRIDE    EQU SIZEOF SCENE_REL

.ERRNZ (SIZEOF CREATIVE_CTX) - 78h
.ERRNZ (SIZEOF SCENE_OBJECT) - 38h
.ERRNZ (SIZEOF GEOM_PART) - 54h
.ERRNZ (SIZEOF SCENE_REL) - 0Ch

ENDIF ; GENESIS_CREATIVE_SHARED_INC