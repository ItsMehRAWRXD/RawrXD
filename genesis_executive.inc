; Genesis executive ABI. Caller provides disjoint, 8-byte aligned arenas.
GX_STATE_BYTES EQU 4280576
GX_WORK_BYTES EQU 7000448
GX_SNAPSHOT_BYTES EQU 1593544
GX_OUTPUT_BYTES EQU 4096
GX_DEPTH_OFFSET EQU 64
GX_LANGUAGE_OFFSET EQU 12416
GX_NGRAM_OFFSET EQU 1593536
GX_ALLOW_CHAT EQU 1
GX_ALLOW_MATH EQU 2
GX_ALLOW_CREATIVE EQU 4
GX_MODE_AUTO EQU 0
GX_MODE_CHAT EQU 1
GX_MODE_MATH EQU 2
GX_MODE_CREATIVE EQU 3
; GX_REQUEST: 72 bytes, qword state/work/input/output/capacity,
; dword allowed/mode/tokens/reserved, qword seed/written.
EXTERN gx_sizes:PROC
EXTERN gx_init:PROC
EXTERN gx_learn_batch:PROC
EXTERN gx_retract:PROC
EXTERN gx_teach:PROC
EXTERN gx_export:PROC
EXTERN gx_import:PROC
EXTERN gx_calc:PROC
EXTERN gx_run:PROC
EXTERN gx_gray:PROC
EXTERN gx_observe:PROC
EXTERN gx_induce:PROC
