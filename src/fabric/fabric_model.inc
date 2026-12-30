; Shared layouts for fabric_model.asm and fabric_tokenizer.asm.
; Matches fabric_model.h.

; FabricModel
M_SHARDS    EQU 0
M_NSHARDS   EQU 8
M_TENSORS   EQU 16
M_NTENSORS  EQU 24
M_META      EQU 32
M_NMETA     EQU 40
M_ARENA     EQU 48
M_THASH     EQU 72
M_TMASK     EQU 80
M_MHASH     EQU 88
M_MMASK     EQU 96
M_ERR       EQU 104
C_BASE      EQU 112
C_SIZE      EQU 120
C_POS       EQU 128
C_WSTART    EQU 136
C_WLEN      EQU 144
C_WIN       EQU 152
M_TCAP      EQU 160
M_SIZE      EQU 176

; FabricArena
A_HEAD      EQU 0
A_CUR       EQU 8
A_END       EQU 16

; FabricShard
S_PATH      EQU 0
S_PATHLEN   EQU 8
S_ID        EQU 16
S_BASE      EQU 24
S_SIZE      EQU 32
S_VERSION   EQU 40
S_TCOUNT    EQU 48
S_KVCOUNT   EQU 56
S_ALIGN     EQU 64
S_DATA      EQU 72
SHARD_SIZE  EQU 80

; FabricTensor
T_NAME      EQU 0
T_NAMELEN   EQU 8
T_TYPE      EQU 16
T_NDIMS     EQU 20
T_DIMS      EQU 24
T_SHARD     EQU 56
T_OFF       EQU 64
T_LOGICAL   EQU 72
T_BYTES     EQU 80
TENSOR_SIZE EQU 88

; FabricMeta
K_KEY       EQU 0
K_KEYLEN    EQU 8
K_TYPE      EQU 16
K_ETYPE     EQU 20
K_NUM       EQU 24
K_TEXT      EQU 32
K_TEXTLEN   EQU 40
K_COUNT     EQU 48
K_ARRAY     EQU 56
META_SIZE   EQU 64

E_MAP       EQU 1
E_INFO      EQU 2
E_MAGIC     EQU 3
E_VERSION   EQU 4
E_COUNTS    EQU 5
E_META      EQU 6
E_SPLITNO   EQU 7
E_ALIGN     EQU 8
E_RANK      EQU 9
E_TYPE      EQU 10
E_TRUNC     EQU 11
E_MISALIGN  EQU 12
E_BOUNDS    EQU 13
E_DUP       EQU 14
E_OVERLAP   EQU 15
E_SPLIT     EQU 16
E_OOM       EQU 17

; Frame: 8 pushes + 0A8h. [rsp+20h..38h] outgoing args, [rsp+40h..0A7h] locals.
FN_ENTER MACRO
    push rbx
    .pushreg rbx
    push rbp
    .pushreg rbp
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 0A8h
    .allocstack 0A8h
    .endprolog
ENDM

FN_LEAVE MACRO
    add rsp, 0A8h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
ENDM

FN_ARG5 EQU 110h
