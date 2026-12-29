; ==============================================================================
; genesis_creative.inc — Creative section structure offsets & constants
; Pure MASM x64 | Zero-CRT | Windows x64 ABI
;
; Defines offsets into the GENESIS_CTX creative fields and creative record sizes.
; ==============================================================================

IFNDEF GENESIS_CREATIVE_INC
GENESIS_CREATIVE_INC EQU 1

; Creative section header (persisted in RAMF)
CREATIVE_SECTION_HDR STRUCT 8
    SchemaVersion   DD ?
    RecordStride    DD ?
    RecordCount     DQ ?
    PayloadBytes    DQ ?
    SectionFlags    DD ?
    Reserved        DD ?
CREATIVE_SECTION_HDR ENDS
.ERRNZ (SIZEOF CREATIVE_SECTION_HDR) - 32

CREATIVE_SECTION_SCHEMA_V1 EQU 1

; Creative property value types
CREATIVE_VALUE_RGBA32 EQU 1
CREATIVE_VALUE_FIXED  EQU 2
CREATIVE_VALUE_CONCEPT EQU 3

; Creative property IDs
CREATIVE_PROP_COLOR EQU 1
CREATIVE_PROP_SHAPE EQU 2
CREATIVE_PROP_RADIUS EQU 3
CREATIVE_PROP_SCALE EQU 4

; GENESIS_CTX creative field offsets (mirror of genesis_g19.inc)
CREATIVE_OFF_SCENE          EQU 0C0h   ; pScene pointer
CREATIVE_OFF_SCENE_COUNT    EQU 0C8h   ; scene_count DWORD
CREATIVE_OFF_SCENE_CAP      EQU 0CCh   ; scene_cap DWORD
CREATIVE_OFF_PROMPT_A       EQU 0D0h   ; pPromptA pointer
CREATIVE_OFF_PROMPT_LEN     EQU 0D8h   ; prompt_len DWORD
CREATIVE_OFF_HTML_BUF       EQU 0E0h   ; pHtmlBuf pointer
CREATIVE_OFF_HTML_LEN       EQU 0E8h   ; html_len DWORD
CREATIVE_OFF_HTML_CAP       EQU 0ECh   ; html_cap DWORD
CREATIVE_OFF_RELS           EQU 0F0h   ; pRels pointer
CREATIVE_OFF_RELS_COUNT     EQU 0F8h   ; rel_count DWORD
CREATIVE_OFF_RELS_CAP       EQU 0FCh   ; rel_cap DWORD
CREATIVE_OFF_PARTS          EQU 0100h  ; pParts pointer
CREATIVE_OFF_PARTS_COUNT    EQU 0108h  ; parts_count DWORD
CREATIVE_OFF_PARTS_CAP      EQU 010Ch  ; parts_cap DWORD
CREATIVE_OFF_PATH_STR       EQU 0110h  ; pPathStr pointer
CREATIVE_OFF_PATH_OFF       EQU 0118h  ; path_off DWORD
CREATIVE_OFF_PATH_CAP       EQU 011Ch  ; path_cap DWORD
CREATIVE_OFF_CANVAS_W       EQU 0120h  ; canvas_w DWORD
CREATIVE_OFF_CANVAS_H       EQU 0124h  ; canvas_h DWORD
CREATIVE_OFF_DRAW_FLAGS     EQU 0130h  ; draw_flags DWORD
CREATIVE_OFF_GENERATION     EQU 0134h  ; generation QWORD

ENDIF ; GENESIS_CREATIVE_INC
