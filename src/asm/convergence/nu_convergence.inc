; ============================================================================
; nu_convergence.inc — NU-UN convergence ABI
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_native.inc

NU_ABI_VERSION          EQU 1

NU_OK                   EQU 1
NU_UNAVAILABLE          EQU 2
NU_REJECTED             EQU 3
NU_INVALID              EQU 4
NU_CANCELLED            EQU 5
NU_RESOURCE_LIMIT       EQU 6
NU_STALE                EQU 7
NU_BUSY                 EQU 8

NU_MODE_NATIVE          EQU 1
NU_MODE_HYBRID          EQU 2
NU_MODE_NEURAL          EQU 3

NU_SOURCE_NATIVE        EQU 1
NU_SOURCE_NEURAL        EQU 2

NU_POLICY_NEURAL        EQU 1

NU_MAX_REGISTRY         EQU 1000000

NU_CONTEXT STRUCT 8

    AbiVersion          QWORD ?
    StructBytes         QWORD ?

    Registry            QWORD ?
    RegistryCount       QWORD ?

    Generation          QWORD ?
    WorkingBudget       QWORD ?

    Policy              QWORD ?
    CancelAddress       QWORD ?

    NeuralContext       QWORD ?
    NeuralExecute       QWORD ?
    NeuralVerify        QWORD ?

    Gate                QWORD ?

NU_CONTEXT ENDS

NU_JOB STRUCT 8

    Request             QWORD ?
    Mode                QWORD ?

    ResultStatus        QWORD ?
    ResultSource        QWORD ?

    SelectedId          QWORD ?
    Attempts            QWORD ?

NU_JOB ENDS

NU_ACQUISITION STRUCT 8

    CandidateId         QWORD ?
    Utility             QWORD ?
    MarginalBytes       QWORD ?

    VerifiedTrials      QWORD ?
    FailedTrials        QWORD ?

    ProvenanceId        QWORD ?
    Generation          QWORD ?

    Flags               QWORD ?

NU_ACQUISITION ENDS

NU_ACQ_VERIFIED         EQU 1
NU_ACQ_RETAINED         EQU 2
NU_ACQ_DISABLED         EQU 4

NU_CERTIFICATE STRUCT 8

    RequiredMask        QWORD ?
    ExecutedMask        QWORD ?
    PassedMask          QWORD ?
    FailedMask          QWORD ?

    SourceGeneration    QWORD ?
    EvidenceGeneration  QWORD ?

NU_CERTIFICATE ENDS
