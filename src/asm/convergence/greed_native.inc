; ============================================================================
; greed_native.inc — Shared GREED native ABI
; Windows x64 MASM
; ============================================================================
OPTION CASEMAP:NONE

GR_OK                   EQU 1
GR_FAIL                 EQU 0

GR_FLAG_VERIFIED        EQU 0001h
GR_FLAG_NATIVE          EQU 0002h
GR_FLAG_RESIDENT        EQU 0004h
GR_FLAG_PINNED          EQU 0008h
GR_FLAG_RETAINED        EQU 0010h
GR_FLAG_DISABLED        EQU 0020h

GR_TIER_CPU             EQU 1
GR_TIER_GPU             EQU 2
GR_TIER_DISK            EQU 3

GR_DEFAULT_BUDGET       EQU 50000000
GR_MAX_ENTRIES          EQU 1000000

GR_RESOURCE STRUCT 8

    RamTotal            QWORD ?
    RamAvailable        QWORD ?
    RamReserve          QWORD ?

    VramTotal           QWORD ?
    VramAvailable       QWORD ?
    VramReserve         QWORD ?

    DiskAvailable       QWORD ?
    DiskReadBytesSec    QWORD ?

    CpuWorkers          QWORD ?
    Flags               QWORD ?

GR_RESOURCE ENDS

GR_BUDGET STRUCT 8

    RamBudget           QWORD ?
    VramBudget          QWORD ?
    DiskBudget          QWORD ?
    PersistentBudget    QWORD ?
    WorkerBudget        QWORD ?

GR_BUDGET ENDS

GR_CAPABILITY STRUCT 8

    CapabilityId        QWORD ?
    CapabilityMask      QWORD ?
    Generation          QWORD ?

    Utility             QWORD ?
    PersistentBytes     QWORD ?
    WorkingBytes        QWORD ?
    EstimatedCycles     QWORD ?

    Flags               QWORD ?

    Context             QWORD ?
    ExecuteProc         QWORD ?
    VerifyProc          QWORD ?

    SuccessCount        QWORD ?
    FailureCount        QWORD ?

GR_CAPABILITY ENDS

GR_EXPERT STRUCT 8

    ExpertId            QWORD ?
    Generation          QWORD ?

    FileOffset          QWORD ?
    SourceBytes         QWORD ?

    ResidentAddress     QWORD ?
    ResidentBytes       QWORD ?

    LastAccess          QWORD ?
    AccessCount         QWORD ?

    Flags               QWORD ?
    Tier                QWORD ?

GR_EXPERT ENDS

GR_STREAM STRUCT 8

    FileBytes           QWORD ?
    SourceOffset        QWORD ?
    SourceBytes         QWORD ?

    BufferBytes         QWORD ?
    MaximumChunk        QWORD ?

    CurrentOffset       QWORD ?
    RemainingBytes      QWORD ?
    CompletedBytes      QWORD ?

GR_STREAM ENDS

GR_CHUNK STRUCT 8

    Position            QWORD ?
    Bytes               QWORD ?

GR_CHUNK ENDS

GR_LEDGER STRUCT 8

    MaximumBytes        QWORD ?
    CommittedBytes      QWORD ?
    ReservedBytes       QWORD ?
    Generation          QWORD ?

GR_LEDGER ENDS

GR_REQUEST STRUCT 8

    CapabilityMask      QWORD ?
    InputAddress        QWORD ?
    InputBytes          QWORD ?

    OutputAddress       QWORD ?
    OutputCapacity      QWORD ?
    OutputBytes         QWORD ?

    Generation          QWORD ?
    Flags               QWORD ?

GR_REQUEST ENDS
