; ============================================================================
; nu_final.inc — Final execution and acquisition ABI for Genesis NU-UN
; Windows x64 MASM, zero CRT, no mandatory neural tensors
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE nu_convergence.inc
INCLUDE nu_registry.inc

NF_VERSION              EQU 1
NF_MAX_BYTES            EQU 50000000
NF_MAX_CANDIDATES       EQU 1000000

NF_OK                   EQU 1
NF_INVALID              EQU 2
NF_REJECTED             EQU 3
NF_BUDGET               EQU 4
NF_IO                   EQU 5
NF_STALE                EQU 6
NF_BUSY                 EQU 7
NF_CANCELLED            EQU 8

; ---------------------------------------------------------------------------
; Acquisition candidate
; ---------------------------------------------------------------------------
NF_CANDIDATE STRUCT 8

    CandidateId         QWORD ?
    CapabilityMask      QWORD ?
    Generation          QWORD ?
    ProvenanceId        QWORD ?

    Payload             QWORD ?
    PayloadBytes        QWORD ?

    UtilityBefore       QWORD ?
    UtilityAfter        QWORD ?

    TrainingTrials      QWORD ?
    TrainingFailures    QWORD ?

    HeldoutTrials       QWORD ?
    HeldoutFailures     QWORD ?

NF_CANDIDATE ENDS

; ---------------------------------------------------------------------------
; Authority context
; ---------------------------------------------------------------------------
NF_AUTHORITY STRUCT 8

    Version             QWORD ?
    StructBytes         QWORD ?

    Generation          QWORD ?
    MaximumBytes        QWORD ?
    CommittedBytes      QWORD ?

    Context             QWORD ?

    EvaluateProc        QWORD ?
    MeasureProc         QWORD ?
    PublishProc         QWORD ?

    CancelAddress       QWORD ?
    Gate                QWORD ?

NF_AUTHORITY ENDS

; ---------------------------------------------------------------------------
; Acquisition receipt
; ---------------------------------------------------------------------------
NF_RECEIPT STRUCT 8

    CandidateId         QWORD ?
    OldGeneration       QWORD ?
    NewGeneration       QWORD ?

    OldBytes            QWORD ?
    NewBytes            QWORD ?

    UtilityGain         QWORD ?
    Status              QWORD ?

NF_RECEIPT ENDS
