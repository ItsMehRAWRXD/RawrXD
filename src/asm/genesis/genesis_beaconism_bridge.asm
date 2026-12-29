; ============================================================================
; genesis_beaconism_bridge.asm — MASM Bridge to Beaconism Residency C ABI
; Connects Genesis sparse indexer eviction to Beaconism ResidencyScheduler
; Pure x64 MASM | Zero CRT | Win64 ABI | Links against beaconism_residency.lib
;
; Stack alignment rule for CALLs from this bridge:
;   Entry RSP ≡ 8 (mod 16). Before each CALL, RSP must be ≡ 0 (mod 16).
;   0 pushes: sub rsp, 28h  (40B ≡ 8 mod 16 → RSP to 0 mod 16 before CALL)
;   1 push:   sub rsp, 30h  (48B ≡ 0 mod 16; push makes RSP 0 mod 16)
;   2 pushes: sub rsp, 28h  (40B ≡ 8 mod 16; 2 pushes make RSP 0 mod 16)
;   Callee receives RSP ≡ 8 mod 16 after CALL pushes return address.
; ============================================================================

OPTION CASEMAP:NONE

.CODE

; ----------------------------------------------------------------------------
; C ABI Imports (beaconism_residency_abi.h -> beaconism_residency.lib)
; ----------------------------------------------------------------------------
EXTERNDEF beaconism_scheduler_create:PROC
EXTERNDEF beaconism_scheduler_destroy:PROC
EXTERNDEF beaconism_configure_host_budget:PROC
EXTERNDEF beaconism_configure_device_budget:PROC
EXTERNDEF beaconism_add_device:PROC
EXTERNDEF beaconism_admit:PROC
EXTERNDEF beaconism_admit_exact_device:PROC
EXTERNDEF beaconism_retain:PROC
EXTERNDEF beaconism_release:PROC
EXTERNDEF beaconism_set_pending:PROC
EXTERNDEF beaconism_complete:PROC
EXTERNDEF beaconism_retire_generation:PROC
EXTERNDEF beaconism_record_access:PROC
EXTERNDEF beaconism_heartbeat_strength:PROC
EXTERNDEF beaconism_evaluate_demand:PROC
EXTERNDEF beaconism_retirement_candidates:PROC
EXTERNDEF beaconism_accounting_snapshot:PROC
EXTERNDEF beaconism_resident_bytes:PROC
EXTERNDEF beaconism_evictions:PROC
EXTERNDEF beaconism_quarantine_device:PROC
EXTERNDEF beaconism_evict_step:PROC
EXTERNDEF beaconism_host_resident_bytes:PROC
EXTERNDEF beaconism_device_resident_bytes:PROC
EXTERNDEF beaconism_set_memoryless_tracking:PROC

; ----------------------------------------------------------------------------
; Genesis Sparse Indexer Import
; ----------------------------------------------------------------------------
EXTERNDEF GenesisIdx_EvictBeaconStep:PROC

; ----------------------------------------------------------------------------
; Public Exports
; ----------------------------------------------------------------------------
PUBLIC GenesisBeacon_CreateScheduler
PUBLIC GenesisBeacon_DestroyScheduler
PUBLIC GenesisBeacon_ConfigureHostBudget
PUBLIC GenesisBeacon_ConfigureDeviceBudget
PUBLIC GenesisBeacon_AddDevice
PUBLIC GenesisBeacon_Admit
PUBLIC GenesisBeacon_AdmitExactDevice
PUBLIC GenesisBeacon_Retain
PUBLIC GenesisBeacon_Release
PUBLIC GenesisBeacon_SetPending
PUBLIC GenesisBeacon_Complete
PUBLIC GenesisBeacon_RetireGeneration
PUBLIC GenesisBeacon_RecordAccess
PUBLIC GenesisBeacon_HeartbeatStrength
PUBLIC GenesisBeacon_EvaluateDemand
PUBLIC GenesisBeacon_RetirementCandidates
PUBLIC GenesisBeacon_AccountingSnapshot
PUBLIC GenesisBeacon_ResidentBytes
PUBLIC GenesisBeacon_Evictions
PUBLIC GenesisBeacon_QuarantineDevice
PUBLIC GenesisBeacon_EvictStep
PUBLIC GenesisBeacon_HostResidentBytes
PUBLIC GenesisBeacon_DeviceResidentBytes
PUBLIC GenesisBeacon_SetMemorylessTracking
PUBLIC GenesisBeacon_EvictBeaconStepCoordinated

; ----------------------------------------------------------------------------
; Constants
; ----------------------------------------------------------------------------
BEACONISM_SIGNAL_INVERSE      EQU 0
BEACONISM_SIGNAL_PREDICTIVE   EQU 1
BEACONISM_SIGNAL_MANDATORY    EQU 2

BEACONISM_ACTION_DORMANT      EQU 0
BEACONISM_ACTION_RETAIN       EQU 1
BEACONISM_ACTION_RESOLVE      EQU 2
BEACONISM_ACTION_BACKPRESSURE EQU 3
BEACONISM_ACTION_QUARANTINED  EQU 4

; ============================================================================
; GenesisBeacon_CreateScheduler -> BeaconismScheduler* beaconism_scheduler_create(void)
; ============================================================================
ALIGN 16
GenesisBeacon_CreateScheduler PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_scheduler_create
    add     rsp, 28h
    ret
GenesisBeacon_CreateScheduler ENDP

; ============================================================================
; GenesisBeacon_DestroyScheduler -> void beaconism_scheduler_destroy(sched)
; RCX = sched
; ============================================================================
ALIGN 16
GenesisBeacon_DestroyScheduler PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_scheduler_destroy
    add     rsp, 28h
    ret
GenesisBeacon_DestroyScheduler ENDP

; ============================================================================
; GenesisBeacon_ConfigureHostBudget -> int beaconism_configure_host_budget(sched, bytes)
; RCX = sched, RDX = bytes
; ============================================================================
ALIGN 16
GenesisBeacon_ConfigureHostBudget PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_configure_host_budget
    add     rsp, 28h
    ret
GenesisBeacon_ConfigureHostBudget ENDP

; ============================================================================
; GenesisBeacon_ConfigureDeviceBudget -> int beaconism_configure_device_budget(sched, device, bytes)
; RCX = sched, EDX = device, R8 = bytes
; ============================================================================
ALIGN 16
GenesisBeacon_ConfigureDeviceBudget PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_configure_device_budget
    add     rsp, 28h
    ret
GenesisBeacon_ConfigureDeviceBudget ENDP

; ============================================================================
; GenesisBeacon_AddDevice -> int beaconism_add_device(sched, name, vramBytes, ramBytes)
; RCX = sched, RDX = name, R8 = vramBytes, R9 = ramBytes
; ============================================================================
ALIGN 16
GenesisBeacon_AddDevice PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_add_device
    add     rsp, 28h
    ret
GenesisBeacon_AddDevice ENDP

; ============================================================================
; GenesisBeacon_Admit -> int beaconism_admit(sched, packageId, recordIndex, bytes, preferredDevice, generationOut)
; RCX=sched, RDX=packageId, R8=recordIndex, R9=bytes
; [RSP+40]=preferredDevice, [RSP+48]=generationOut   (1 push = 8B offset)
; ============================================================================
ALIGN 16
GenesisBeacon_Admit PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    ; Register args already correct: RCX=sched, RDX=packageId, R8=recordIndex, R9=bytes
    ; Copy stack args 5+ into shadow space for the callee.
    ; After push rbx + sub rsp,30h: RSP = entry - 56. Caller arg5 @ entry+40 -> [RSP+96], arg6 @ entry+48 -> [RSP+104]
    mov     rax, [rsp + 96]              ; caller arg5 = preferredDevice
    mov     [rsp + 32], rax              ; callee arg5
    mov     rax, [rsp + 104]             ; caller arg6 = generationOut
    mov     [rsp + 40], rax              ; callee arg6
    call    beaconism_admit
    add     rsp, 30h
    pop     rbx
    ret
GenesisBeacon_Admit ENDP

; ============================================================================
; GenesisBeacon_AdmitExactDevice -> int beaconism_admit_exact_device(sched, packageId, recordIndex, bytes, device, generationOut)
; Same stack layout as Admit
; ============================================================================
ALIGN 16
GenesisBeacon_AdmitExactDevice PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    ; Register args already correct: RCX=sched, RDX=packageId, R8=recordIndex, R9=bytes
    mov     rax, [rsp + 96]              ; caller arg5 = device
    mov     [rsp + 32], rax              ; callee arg5
    mov     rax, [rsp + 104]             ; caller arg6 = generationOut
    mov     [rsp + 40], rax              ; callee arg6
    call    beaconism_admit_exact_device
    add     rsp, 30h
    pop     rbx
    ret
GenesisBeacon_AdmitExactDevice ENDP

; ============================================================================
; GenesisBeacon_Retain -> int beaconism_retain(sched, packageId, recordIndex)
; ============================================================================
ALIGN 16
GenesisBeacon_Retain PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_retain
    add     rsp, 28h
    ret
GenesisBeacon_Retain ENDP

; ============================================================================
; GenesisBeacon_Release -> void beaconism_release(sched, packageId, recordIndex)
; ============================================================================
ALIGN 16
GenesisBeacon_Release PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_release
    add     rsp, 28h
    ret
GenesisBeacon_Release ENDP

; ============================================================================
; GenesisBeacon_SetPending -> int beaconism_set_pending(sched, packageId, recordIndex, pending)
; ============================================================================
ALIGN 16
GenesisBeacon_SetPending PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_set_pending
    add     rsp, 28h
    ret
GenesisBeacon_SetPending ENDP

; ============================================================================
; GenesisBeacon_Complete -> void beaconism_complete(sched, packageId, recordIndex)
; ============================================================================
ALIGN 16
GenesisBeacon_Complete PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_complete
    add     rsp, 28h
    ret
GenesisBeacon_Complete ENDP

; ============================================================================
; GenesisBeacon_RetireGeneration -> int beaconism_retire_generation(sched, packageId, recordIndex, generation, elapsedEpochs, physicalRetired)
; RCX=sched, RDX=packageId, R8=recordIndex, R9=generation
; [RSP+40]=elapsedEpochs, [RSP+48]=physicalRetired   (1 push)
; ============================================================================
ALIGN 16
GenesisBeacon_RetireGeneration PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    ; Register args already correct: RCX=sched, RDX=packageId, R8=recordIndex, R9=generation
    mov     rax, [rsp + 96]              ; caller arg5 = elapsedEpochs
    mov     [rsp + 32], rax              ; callee arg5
    mov     rax, [rsp + 104]             ; caller arg6 = physicalRetired
    mov     [rsp + 40], rax              ; callee arg6
    call    beaconism_retire_generation
    add     rsp, 30h
    pop     rbx
    ret
GenesisBeacon_RetireGeneration ENDP

; ============================================================================
; GenesisBeacon_RecordAccess -> uint64_t beaconism_record_access(sched, packageId, recordIndex)
; ============================================================================
ALIGN 16
GenesisBeacon_RecordAccess PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_record_access
    add     rsp, 28h
    ret
GenesisBeacon_RecordAccess ENDP

; ============================================================================
; GenesisBeacon_HeartbeatStrength -> uint64_t beaconism_heartbeat_strength(sched, packageId, recordIndex, elapsedEpochs)
; ============================================================================
ALIGN 16
GenesisBeacon_HeartbeatStrength PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_heartbeat_strength
    add     rsp, 28h
    ret
GenesisBeacon_HeartbeatStrength ENDP

; ============================================================================
; GenesisBeacon_EvaluateDemand -> int beaconism_evaluate_demand(sched, packageId, recordIndex, signal)
; ============================================================================
ALIGN 16
GenesisBeacon_EvaluateDemand PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_evaluate_demand
    add     rsp, 28h
    ret
GenesisBeacon_EvaluateDemand ENDP

; ============================================================================
; GenesisBeacon_RetirementCandidates -> size_t beaconism_retirement_candidates(sched, packageId, first, count, elapsedEpochs, limit, out)
; RCX=sched, RDX=packageId, R8=first, R9=count
; [RSP+48]=elapsedEpochs, [RSP+56]=limit, [RSP+64]=out   (2 pushes = 16B offset)
; ============================================================================
ALIGN 16
GenesisBeacon_RetirementCandidates PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    ; rcx=sched, rdx=packageId, r8=first, r9=count (register args, untouched)
    ; Copy caller stack args 5+ into our shadow space for the callee:
    ;   callee arg5=[RSP+32], arg6=[RSP+40], arg7=[RSP+48]
    mov     rax, [rsp + 104]          ; caller arg5 = elapsedEpochs
    mov     [rsp + 32], rax           ; callee arg5
    mov     rax, [rsp + 112]          ; caller arg6 = limit
    mov     [rsp + 40], rax           ; callee arg6
    mov     rax, [rsp + 120]          ; caller arg7 = out
    mov     [rsp + 48], rax           ; callee arg7

    call    beaconism_retirement_candidates

    add     rsp, 30h
    pop     rsi
    pop     rbx
    ret
GenesisBeacon_RetirementCandidates ENDP

; ============================================================================
; GenesisBeacon_AccountingSnapshot -> int beaconism_accounting_snapshot(sched, out)
; RCX = sched, RDX = out
; ============================================================================
ALIGN 16
GenesisBeacon_AccountingSnapshot PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_accounting_snapshot
    add     rsp, 28h
    ret
GenesisBeacon_AccountingSnapshot ENDP

; ============================================================================
; GenesisBeacon_ResidentBytes -> size_t beaconism_resident_bytes(sched)
; ============================================================================
ALIGN 16
ALIGN 16
GenesisBeacon_ResidentBytes PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_resident_bytes
    add     rsp, 28h
    ret
GenesisBeacon_ResidentBytes ENDP

; ============================================================================
; GenesisBeacon_Evictions -> uint64_t beaconism_evictions(sched)
; ============================================================================
ALIGN 16
GenesisBeacon_Evictions PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_evictions
    add     rsp, 28h
    ret
GenesisBeacon_Evictions ENDP

; ============================================================================
; GenesisBeacon_QuarantineDevice -> void beaconism_quarantine_device(sched, device)
; ============================================================================
ALIGN 16
GenesisBeacon_QuarantineDevice PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_quarantine_device
    add     rsp, 28h
    ret
GenesisBeacon_QuarantineDevice ENDP

; ============================================================================
; GenesisBeacon_EvictStep -> int beaconism_evict_step(sched, budget)
; ============================================================================
ALIGN 16
GenesisBeacon_EvictStep PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_evict_step
    add     rsp, 28h
    ret
GenesisBeacon_EvictStep ENDP

; ============================================================================
; GenesisBeacon_HostResidentBytes -> size_t beaconism_host_resident_bytes(sched)
; ============================================================================
ALIGN 16
GenesisBeacon_HostResidentBytes PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_host_resident_bytes
    add     rsp, 28h
    ret
GenesisBeacon_HostResidentBytes ENDP

; ============================================================================
; GenesisBeacon_DeviceResidentBytes -> int beaconism_device_resident_bytes(sched, device, bytes_out)
; ============================================================================
ALIGN 16
GenesisBeacon_DeviceResidentBytes PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_device_resident_bytes
    add     rsp, 28h
    ret
GenesisBeacon_DeviceResidentBytes ENDP

; ============================================================================
; GenesisBeacon_SetMemorylessTracking -> void beaconism_set_memoryless_tracking(sched, enabled)
; ============================================================================
ALIGN 16
GenesisBeacon_SetMemorylessTracking PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    beaconism_set_memoryless_tracking
    add     rsp, 28h
    ret
GenesisBeacon_SetMemorylessTracking ENDP

; ============================================================================
; GenesisBeacon_EvictBeaconStepCoordinated
; Coordinated eviction: Beaconism step + sparse index heat cursor step.
; RCX = BeaconismScheduler* sched
; RDX = DGST_INDEX_STATE* pIndexState
; R8D = uint32_t beaconBudget
; R9D = uint32_t indexBudget
; Returns: RAX = total evicted
; ============================================================================
ALIGN 16
GenesisBeacon_EvictBeaconStepCoordinated PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    mov     rbx, rcx                      ; RBX = sched
    mov     rsi, rdx                      ; RSI = pIndexState

    ; Step 1: Beaconism eviction
    mov     rcx, rbx
    mov     edx, r8d
    call    beaconism_evict_step
    mov     [rsp + 32], eax               ; [rsp+32] = beacon evictions (shadow slot)

    ; Step 2: Sparse index eviction (heat-based cursor)
    mov     rcx, rsi
    mov     edx, r9d
    call    GenesisIdx_EvictBeaconStep
    add     eax, [rsp + 32]               ; total = index + beacon evictions

    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
GenesisBeacon_EvictBeaconStepCoordinated ENDP

END
