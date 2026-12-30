; ============================================================================
; nu_combiner_contract.inc -- NU Combiner Contract V1 on FabricSpace (x64 MASM)
;
; Scope: model-byte resolution, routing, reading and verification only.
; The combiner does not combine model outputs or define multi-model inference.
; combiner_semantics=LAYOUT_VERIFIED
; ============================================================================

NU_COMBINER_CONTRACT_VERSION    EQU 1

NU_FABRIC_CAPACITY              EQU 0000032000000000h
NU_CHUNK_BYTES                  EQU 10000h
NU_MAX_SHARDS                   EQU 64
NU_NAME_BYTES                   EQU 56

NU_STATUS_OK                    EQU 0
NU_STATUS_INVALID               EQU 1
NU_STATUS_OOM                   EQU 2
NU_STATUS_IO                    EQU 3
NU_STATUS_UNMAPPED              EQU 4
NU_STATUS_NOT_IMPLEMENTED       EQU 5
NU_STATUS_BUSY                  EQU 6
NU_STATUS_CORRUPT               EQU 9
NU_STATUS_AMBIGUOUS             EQU 10
NU_STATUS_TABLE_FULL            EQU 11

NU_BACKEND_UNAVAILABLE          EQU 0
NU_BACKEND_CPU_FABRIC           EQU 1
NU_BACKEND_GPU_VULKAN           EQU 2

NU_ROUTE_FLAG_DEFAULT           EQU 0
NU_ROUTE_FLAG_STRICT_GPU        EQU 1

NU_REASON_CPU_DEFAULT           EQU 1
NU_REASON_GPU_FALLBACK_CPU      EQU 2
NU_REASON_GPU_STRICT_REJECTED   EQU 3
NU_REASON_UNMAPPED_RANGE        EQU 4
NU_REASON_OUT_OF_BOUNDS         EQU 5
NU_REASON_INVALID_REQUEST       EQU 6

; NU_RESOLVE_RESULT (128 bytes)
NU_RESOLVE_RESULT_SIZE          EQU 128
NURES_OFF_TENSOR_IDX            EQU 00h
NURES_OFF_SHARD_SLOT            EQU 04h
NURES_OFF_GGML_TYPE             EQU 08h
NURES_OFF_NDIMS                 EQU 0Ch
NURES_OFF_FILE_OFFSET           EQU 10h
NURES_OFF_NBYTES                EQU 18h
NURES_OFF_LOGICAL_START         EQU 20h
NURES_OFF_DIMS                  EQU 28h
NURES_OFF_NAME                  EQU 48h

; NU_ROUTE_DECISION (64 bytes)
NU_ROUTE_DECISION_SIZE          EQU 64
NURT_OFF_BACKEND_ID             EQU 00h
NURT_OFF_REASON_CODE            EQU 04h
NURT_OFF_MAX_CHUNK              EQU 08h
NURT_OFF_SHARD_SLOT             EQU 0Ch
NURT_OFF_LOGICAL_START          EQU 10h
NURT_OFF_LENGTH                 EQU 18h
NURT_OFF_EST_CHUNKS             EQU 20h
NURT_OFF_STATUS                 EQU 28h
NURT_OFF_FLAGS                  EQU 2Ch
NURT_OFF_RESERVED               EQU 30h

; NU_DISPATCH_REQ (64 bytes). A null dst_buf reads through a 64 KiB scratch
; buffer and produces only the digest.
NU_DISPATCH_REQ_SIZE            EQU 64
NUDR_OFF_REQ_ID                 EQU 00h
NUDR_OFF_LOGICAL_START          EQU 08h
NUDR_OFF_LENGTH                 EQU 10h
NUDR_OFF_DST_BUF                EQU 18h
NUDR_OFF_ROUTE_PTR              EQU 20h
NUDR_OFF_FLAGS                  EQU 28h
NUDR_OFF_RESERVED               EQU 30h

; NU_DISPATCH_COMPLETION (64 bytes)
NU_DISPATCH_COMPLETION_SIZE     EQU 64
NUDC_OFF_REQ_ID                 EQU 00h
NUDC_OFF_STATUS                 EQU 08h
NUDC_OFF_BACKEND_ID             EQU 0Ch
NUDC_OFF_BYTES_READ             EQU 10h
NUDC_OFF_CHUNKS_DONE            EQU 18h
NUDC_OFF_DIGEST32               EQU 20h

; NU_AGGREGATE_CTX (64 bytes)
NU_AGGREGATE_CTX_SIZE           EQU 64
NUAG_OFF_TOTAL_REQS             EQU 00h
NUAG_OFF_OK_REQS                EQU 08h
NUAG_OFF_FAIL_REQS              EQU 10h
NUAG_OFF_FIRST_ERR              EQU 18h
NUAG_OFF_FINALIZED              EQU 1Ch
NUAG_OFF_TOTAL_BYTES            EQU 20h
NUAG_OFF_HHASH                  EQU 28h
NUAG_OFF_RESERVED               EQU 30h

; NU_AGGREGATE_RECEIPT (64 bytes). Digest is SHA-256 over the concatenated
; payloads of succeeded requests in the order they were added.
NU_AGGREGATE_RECEIPT_SIZE       EQU 64
NURC_OFF_CONTRACT_VER           EQU 00h
NURC_OFF_STATUS                 EQU 04h
NURC_OFF_TOTAL_REQS             EQU 08h
NURC_OFF_OK_REQS                EQU 0Ch
NURC_OFF_FAIL_REQS              EQU 10h
NURC_OFF_RESERVED0              EQU 14h
NURC_OFF_TOTAL_BYTES            EQU 18h
NURC_OFF_DIGEST32               EQU 20h

; Frame: 8 pushes + 0C8h locals. [rsp+00h..1Fh] shadow, [rsp+20h..38h]
; outgoing arguments, [rsp+40h..0C7h] locals.
NU_ENTER MACRO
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
    sub rsp, 0C8h
    .allocstack 0C8h
    .endprolog
ENDM

NU_LEAVE MACRO
    add rsp, 0C8h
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

NU_ARG5 EQU 130h

NU_ZERO64 MACRO base
    LOCAL loop_label
    xor eax, eax
    xor ecx, ecx
loop_label:
    mov qword ptr [base + rcx*8], rax
    inc ecx
    cmp ecx, 8
    jb loop_label
ENDM
