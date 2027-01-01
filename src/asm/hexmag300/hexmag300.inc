; =============================================================================
; hexmag300.inc — HexMag 300 collective intelligence core (additive)
; =============================================================================
; 300 logical expert descriptors. One shared reasoning state.
; Sparse adaptive activation. Shared worker pool (max 8).
; 300 registered experts != 300 processes != 300 loaded models.
; Existing HexMag 3-role path is unchanged and remains separately callable.
; Kernel32 only. CRT=0. x64 MASM. Microsoft x64 ABI.
; =============================================================================

IFNDEF HEXMAG300_INC
HEXMAG300_INC EQU 1

OPTION CASEMAP:NONE

; ---- counts / limits ----
HM3_EXPERT_COUNT        EQU     300
HM3_POOL_MAX            EQU     8
HM3_MAX_ACTIVE          EQU     16
HM3_MAX_CYCLES          EQU     8
HM3_HASH_HIST           EQU     8
HM3_OBJ_BYTES           EQU     512
HM3_FACTS_BYTES         EQU     768
HM3_CAND_BYTES          EQU     512
HM3_MISS_BYTES          EQU     256
HM3_RESULT_BYTES        EQU     512
HM3_RELAY_BYTES         EQU     2048

; ---- expert bind / family ----
HM3_UNBOUND             EQU     0
HM3_BOUND               EQU     1
HM3_MISSING             EQU     0

HM3_FAM_NONE            EQU     0
HM3_FAM_PARSE           EQU     1
HM3_FAM_MATH            EQU     2
HM3_FAM_CODE            EQU     3
HM3_FAM_VERIFY          EQU     4
HM3_FAM_META            EQU     5

; ---- request kind ----
HM3_KIND_UNKNOWN        EQU     0
HM3_KIND_MATH           EQU     1
HM3_KIND_CODE           EQU     2
HM3_KIND_UNSUPPORTED    EQU     3

; ---- math ops ----
HM3_OP_NONE             EQU     0
HM3_OP_ADD              EQU     1
HM3_OP_SUB              EQU     2
HM3_OP_MUL              EQU     3
HM3_OP_DIV              EQU     4
HM3_OP_MOD              EQU     5
HM3_OP_GCD              EQU     6
HM3_OP_LCM              EQU     7
HM3_OP_POW              EQU     8
HM3_OP_MIN              EQU     9
HM3_OP_MAX              EQU     10
HM3_OP_FIB              EQU     11
HM3_OP_FACT             EQU     12
HM3_OP_PRIME            EQU     13

; ---- code ops ----
HM3_COP_NONE            EQU     0
HM3_COP_BRACES          EQU     1
HM3_COP_PARENS          EQU     2
HM3_COP_LINES           EQU     3
HM3_COP_SEMIS           EQU     4

; ---- phases ----
HM3_PH_NONE             EQU     0
HM3_PH_OBTAIN           EQU     1
HM3_PH_KNOW             EQU     2
HM3_PH_CREATE           EQU     3
HM3_PH_VERIFY           EQU     4
HM3_PH_RELAY            EQU     5
HM3_PH_RETAIN           EQU     6

; ---- status ----
HM3_OK                  EQU     0
HM3_ERR_NOT_INIT        EQU     1
HM3_ERR_BAD_ARG         EQU     2
HM3_ERR_UNSUPPORTED     EQU     3
HM3_ERR_VERIFY          EQU     4
HM3_ERR_CYCLE           EQU     5
HM3_ERR_STALL           EQU     6
HM3_ERR_UNBOUND         EQU     7
HM3_ERR_MISSING         EQU     8
HM3_NEED_RELAY          EQU     9
HM3_ERR_NO_PROGRESS     EQU     10
HM3_ERR_ALREADY         EQU     11

; ---- expert return ----
HM3_EX_NOP              EQU     0
HM3_EX_HIT              EQU     1
HM3_EX_FAIL             EQU     2

; ---- progress bits ----
HM3_PROG_OBJ            EQU     1
HM3_PROG_FACTS          EQU     2
HM3_PROG_CAND           EQU     4
HM3_PROG_VERIFY         EQU     8

HM3_EXPERT STRUCT
    id                  DWORD   ?
    family              DWORD   ?
    cap_mask            DWORD   ?
    bind_status         DWORD   ?
    name_hash           QWORD   ?
    exec                QWORD   ?
HM3_EXPERT ENDS

HM3_STATE STRUCT
    initialized         DWORD   ?
    registered          DWORD   ?
    bound               DWORD   ?
    unbound             DWORD   ?
    activated           DWORD   ?
    cycle               DWORD   ?
    max_cycles          DWORD   ?
    last_status         DWORD   ?
    last_phase          DWORD   ?
    kind                DWORD   ?
    op                  DWORD   ?
    code_op             DWORD   ?
    verified            DWORD   ?
    retained            DWORD   ?
    progress            DWORD   ?
    last_progress       DWORD   ?
    stall_count         DWORD   ?
    hash_count          DWORD   ?
    n0                  QWORD   ?
    n1                  QWORD   ?
    n0_ok               DWORD   ?
    n1_ok               DWORD   ?
    objective_len       DWORD   ?
    facts_len           DWORD   ?
    candidate_len       DWORD   ?
    missing_len         DWORD   ?
    result_len          DWORD   ?
    retained_len        DWORD   ?
    state_hash          QWORD   ?
    metric              QWORD   ?
    pool_runs           DWORD   ?
    pool_slots_used     DWORD   ?
    process_spawns      DWORD   ?
    models_loaded       DWORD   ?
    activated_ids       DWORD   HM3_MAX_ACTIVE DUP(?)
    pool_ids            DWORD   HM3_POOL_MAX DUP(?)
    hash_hist           QWORD   HM3_HASH_HIST DUP(?)
    objective           BYTE    HM3_OBJ_BYTES DUP(?)
    facts               BYTE    HM3_FACTS_BYTES DUP(?)
    candidate           BYTE    HM3_CAND_BYTES DUP(?)
    missing             BYTE    HM3_MISS_BYTES DUP(?)
    result              BYTE    HM3_RESULT_BYTES DUP(?)
    retained_blob       BYTE    HM3_RESULT_BYTES DUP(?)
    relay_obj           BYTE    HM3_OBJ_BYTES DUP(?)
    relay_facts         BYTE    HM3_FACTS_BYTES DUP(?)
    relay_cand          BYTE    HM3_CAND_BYTES DUP(?)
    relay_miss          BYTE    HM3_MISS_BYTES DUP(?)
    relay_obj_len       DWORD   ?
    relay_facts_len     DWORD   ?
    relay_cand_len      DWORD   ?
    relay_miss_len      DWORD   ?
    experts             HM3_EXPERT HM3_EXPERT_COUNT DUP(<>)
HM3_STATE ENDS

ENDIF
