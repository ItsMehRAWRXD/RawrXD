; ============================================================================
; nu_registry.inc — Persistent registry ABI
; Stable identifiers, no process-local function pointers
; ============================================================================
OPTION CASEMAP:NONE

NU_REGISTRY_VERSION     EQU 1
NU_REGISTRY_ACTIVE      EQU 1
NU_REGISTRY_VERIFIED    EQU 2

NU_RECORD STRUCT 8

    CapabilityId        QWORD ?
    CapabilityMask      QWORD ?

    ImplementationId    QWORD ?
    ImplementationVer   QWORD ?

    Generation          QWORD ?
    ProvenanceId        QWORD ?

    Utility             QWORD ?
    PersistentBytes     QWORD ?
    WorkingBytes        QWORD ?
    EstimatedCycles     QWORD ?

    SuccessCount        QWORD ?
    FailureCount        QWORD ?

    Flags               QWORD ?

NU_RECORD ENDS

NU_BINDING STRUCT 8

    ImplementationId    QWORD ?
    ImplementationVer   QWORD ?

    Context             QWORD ?
    ExecuteProc         QWORD ?
    VerifyProc          QWORD ?

NU_BINDING ENDS
