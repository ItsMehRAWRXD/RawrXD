; ==============================================================================
; genesis_g19.inc — Canonical ABI, RAMF v2 Persistence Layout & Constants (B19)
; Architecture: Windows x64 (MASM64), Zero-CRT, Fail-Closed, Deterministic
; Resolves: C43-C64 (Layout/Alignment/ABI/Capacity/Determinism)
;
; Compatible with existing exports:
;   genesis_core.asm:   GenesisDictIntern, GenesisEdgeAdd, GenesisObserve,
;                       GenesisAim, GenesisStep, GenesisTraverseNeighbors
;   ramf_core.asm:      RamfAddFact, RamfProvePath, RamfSolveCDCL, RamfRunVM
;   ramf_wave_a_core.asm: RamfDigestKnowledgeMultiRel, RamfLoadAndValidateKnowledge,
;                       RamfDeduceReachable, RamfScoreHypothesisMDLStrict
; ==============================================================================

IFNDEF GENESIS_G19_INC
GENESIS_G19_INC EQU 1

OPTION CASEMAP:NONE

; ------------------------------------------------------------------------------
; 1. Win32 Zero-CRT Constants & Prototypes
; ------------------------------------------------------------------------------
STD_OUTPUT_HANDLE               EQU -11
STD_ERROR_HANDLE                EQU -12

GENERIC_READ                    EQU 80000000h
GENERIC_WRITE                   EQU 40000000h
FILE_SHARE_READ                 EQU 00000001h
OPEN_EXISTING                   EQU 3
CREATE_ALWAYS                   EQU 2
FILE_ATTRIBUTE_NORMAL           EQU 00000080h
FILE_ATTRIBUTE_DIRECTORY        EQU 00000010h
FILE_ATTRIBUTE_REPARSE_POINT    EQU 00000400h
INVALID_HANDLE_VALUE            EQU -1

MEM_COMMIT                      EQU 00001000h
MEM_RESERVE                     EQU 00002000h
MEM_RELEASE                     EQU 00008000h
PAGE_READWRITE                  EQU 04h
PAGE_READONLY                   EQU 02h
FILE_MAP_READ                   EQU 00000004h

MOVEFILE_REPLACE_EXISTING       EQU 00000001h
MOVEFILE_WRITE_THROUGH          EQU 00000008h

EXTERNDEF ExitProcess:PROC
EXTERNDEF GetCommandLineW:PROC
EXTERNDEF CommandLineToArgvW:PROC
EXTERNDEF LocalFree:PROC
EXTERNDEF GetStdHandle:PROC
EXTERNDEF GetModuleHandleW:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF CreateFileW:PROC
EXTERNDEF ReadFile:PROC
EXTERNDEF SetFilePointerEx:PROC
EXTERNDEF GetFileSizeEx:PROC
EXTERNDEF FlushFileBuffers:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF MoveFileExW:PROC
EXTERNDEF DeleteFileW:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC
EXTERNDEF GetLastError:PROC
EXTERNDEF WideCharToMultiByte:PROC
EXTERNDEF FindFirstFileW:PROC
EXTERNDEF FindNextFileW:PROC
EXTERNDEF FindClose:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF PrintU32:PROC

; ------------------------------------------------------------------------------
; 2. CLI Modes & Fail-Closed Status Codes
; ------------------------------------------------------------------------------
MODE_NONE                       EQU 00000000h
MODE_LEARN                      EQU 00000001h
MODE_SAVE                       EQU 00000002h
MODE_LOAD                       EQU 00000004h
MODE_ASK                        EQU 00000008h
MODE_VERIFY                     EQU 00000010h
MODE_INSPECT                    EQU 00000020h
MODE_CERTIFY                    EQU 00000040h
MODE_LEARN_SOURCE               EQU 00000080h
MODE_HELP                       EQU 00000100h
MODE_CREATIVE                   EQU 00000200h
MODE_SAVE_V4                    EQU 00000400h
MODE_LOAD_V4                    EQU 00000800h
MODE_PROVE                      EQU 00001000h

GEN_OK                          EQU 0
GEN_ERR_ARGS                    EQU 1
GEN_ERR_IO                      EQU 2
GEN_ERR_MAGIC                   EQU 3
GEN_ERR_VERSION                 EQU 4
GEN_ERR_CHECKSUM                EQU 5
GEN_ERR_ALIGN                   EQU 6
GEN_ERR_CAPACITY                EQU 7
GEN_ERR_CORRUPT                 EQU 8
GEN_ERR_VERIFY_FAIL             EQU 9
GEN_ERR_OOM                     EQU 10

; ------------------------------------------------------------------------------
; 3. Capacity Defaults & Pre-Struct Constants
; ------------------------------------------------------------------------------
SENTENCE_WINDOW_CAP             EQU 64

INIT_CAP_CONCEPTS               EQU 8192        ; 8K concepts
INIT_CAP_EDGES                  EQU 16384       ; 16K edges
INIT_CAP_PROVENANCE             EQU 8192        ; 8K provenance records
INIT_CAP_LEXICON_BYTES          EQU 131072      ; 128 KiB string pool
INIT_CAP_TRIPLES                EQU 8192        ; 8K triples
INIT_HASH_BUCKETS               EQU 16384       ; 16K open-addressed slots

RAMF_MAGIC_V2                   EQU 464D4152h   ; 'RAMF' little-endian (32-bit)
RAMF_VERSION_V2                 EQU 0002h       ; Version 2 (16-bit WORD)
RAMF_VERSION_V3                 EQU 0003h       ; Version 3 adds generation metadata
RAMF_VERSION_V4                 EQU 0004h       ; Version 4 adds creative properties
RAMF_SECTION_COUNT_V2V3         EQU 6
RAMF_SECTION_COUNT_V4           EQU 7

RAMF_HEADER_SIZE                EQU 64          ; 0x40
RAMF_SECTION_DESC_SIZE          EQU 48          ; 0x30
RAMF_SECTION_COUNT              EQU 6           ; explicit 6-section layout

; 64 + (6 * 48) = 352 -> rounded up to 64-byte boundary = 384 (180h)
RAMF_FIRST_PAYLOAD_OFFSET       EQU ((RAMF_HEADER_SIZE + (RAMF_SECTION_COUNT * RAMF_SECTION_DESC_SIZE) + 63) AND 0FFFFFFC0h)

; V4 layout: 64 + (7 * 48) = 400 -> rounded up to 64-byte boundary = 448 (1C0h)
RAMF_FIRST_PAYLOAD_OFFSET_V4    EQU ((RAMF_HEADER_SIZE + (RAMF_SECTION_COUNT_V4 * RAMF_SECTION_DESC_SIZE) + 63) AND 0FFFFFFC0h)

; Section IDs
SEC_ID_CONCEPTS                 EQU 1           ; CONCEPT_REC array
SEC_ID_CSR_ROW_PTR              EQU 2           ; DWORD array (concept_count + 1)
SEC_ID_CSR_EDGES                EQU 3           ; CSR_EDGE array
SEC_ID_PROVENANCE               EQU 4           ; PROVENANCE_REC array
SEC_ID_LEXICON_STR              EQU 5           ; packed UTF-8 NUL-terminated strings
SEC_ID_TRIPLES                  EQU 6           ; TRIPLE_REC array
SEC_ID_CREATIVE_PROPERTIES      EQU 7           ; version-4 typed creative records

; ------------------------------------------------------------------------------
; 4. Concept & Relation Enums (legacy numeric IDs preserved)
; ------------------------------------------------------------------------------
CONCEPT_KIND_UNKNOWN            EQU 0
CONCEPT_KIND_TERM               EQU 1
CONCEPT_KIND_ENTITY             EQU 2
CONCEPT_KIND_PROC               EQU 3
CONCEPT_KIND_STRUCT             EQU 4
CONCEPT_KIND_CONST              EQU 5
CONCEPT_KIND_MODULE             EQU 6
CONCEPT_KIND_MACRO              EQU 7

REL_NONE                        EQU 0
REL_TRANSITION                  EQU 1           ; directional sequence transition
REL_IS_A                        EQU 2
REL_HAS_PART                    EQU 3
REL_CAUSES                      EQU 4
REL_REQUIRES                    EQU 5
REL_DEFINES                     EQU 6
REL_CALLS                       EQU 7
REL_REFERENCES                  EQU 8
REL_CONTRADICTS                 EQU 9

; ------------------------------------------------------------------------------
; 4A. B20 Epistemic and verification ABI (side tables; RAMF v2 unchanged)
; ------------------------------------------------------------------------------
EPI_UNKNOWN                     EQU 0
EPI_HYPOTHESIS                  EQU 1
EPI_SUPPORTED                   EQU 2
EPI_VERIFIED                    EQU 3
EPI_REFUTED                     EQU 4
EPI_CONFLICTED                  EQU 5
EPI_STALE                       EQU 6
EVID_NONE                       EQU 0000h
EVID_OBSERVED                   EQU 0001h
EVID_INFERRED                   EQU 0002h
EVID_SOURCE                     EQU 0004h
EVID_ARTIFACT                   EQU 0008h
EVID_RUNTIME                    EQU 0010h
EVID_ARITHMETIC                 EQU 0020h
EVID_USER_ASSERTED              EQU 0040h
EVID_EXTERNAL                   EQU 0080h
REASON_READ_ONLY                EQU 0001h
REASON_REPRODUCIBLE             EQU 0002h
REASON_CONFLICT                 EQU 0004h
REASON_REVISION                 EQU 0008h
REASON_STALE                    EQU 0010h
CHECK_NOT_RUN                   EQU 0
CHECK_PASS                      EQU 1
CHECK_FAIL                      EQU 2
CHECK_INCONCLUSIVE              EQU 3
CHECK_ERROR                     EQU 4
CHECK_UNAVAILABLE               EQU 5
CONF_ZERO                       EQU 00000000h
CONF_LOW                        EQU 00004000h
CONF_MEDIUM                     EQU 00008000h
CONF_HIGH                       EQU 0000C000h
CONF_FULL                       EQU 00010000h
INVALID_ID                     EQU 0FFFFFFFFh
PROPOSER_NATIVE                EQU 1
CHK_CSR_TERMINAL                EQU 4
CHK_CSR_MONOTONIC               EQU 5
CHK_QUEUE_BOUNDS                EQU 17
CHK_VISITED_PARITY              EQU 18
CHK_MAX                         EQU 24

SRC_KIND_TEXT                   EQU 1
SRC_KIND_MASM                   EQU 2
SRC_KIND_CPP                    EQU 3
SRC_KIND_HEADER                 EQU 4
SRC_KIND_CMAKE                  EQU 5

; ------------------------------------------------------------------------------
; 5. Binary Persistence Structures
; ------------------------------------------------------------------------------

; RAMF_HDR — Exactly 64 bytes (40h)
RAMF_HDR STRUCT 8
    magic               DD ?        ; 00h: RAMF_MAGIC_V2
    version             DW ?        ; 04h: RAMF_VERSION_V2
    section_count       DW ?        ; 06h: RAMF_SECTION_COUNT
    flags               DD ?        ; 08h
    concept_count       DD ?        ; 0Ch
    edge_count          DD ?        ; 10h
    prov_count          DD ?        ; 14h
    triple_count        DD ?        ; 18h
    lexicon_bytes       DD ?        ; 1Ch
    total_file_size     DQ ?        ; 20h
    file_crc64          DQ ?        ; 28h: CRC-64/XZ over [0 .. total_file_size) with this field zeroed
    first_payload_off   DD ?        ; 30h: must equal RAMF_FIRST_PAYLOAD_OFFSET (180h)
    reserved0           DD ?        ; 34h: must be 0
    reserved1           DQ ?        ; 38h: pads to exact 64 bytes
RAMF_HDR ENDS

; RAMF_SEC_DESC — Exactly 48 bytes (30h)
RAMF_SEC_DESC STRUCT 8
    sec_id              DD ?        ; 00h: SEC_ID_*
    sec_flags           DD ?        ; 04h
    file_offset         DQ ?        ; 08h: 64-byte aligned
    byte_length         DQ ?        ; 10h
    record_count        DD ?        ; 18h
    record_stride       DD ?        ; 1Ch
    sec_crc64           DQ ?        ; 20h
    reserved0           DQ ?        ; 28h: pads to exact 48 bytes
RAMF_SEC_DESC ENDS

; CONCEPT_REC — Exactly 32 bytes (20h)
CONCEPT_REC STRUCT 8
    concept_id          DD ?        ; 00h: dense 0-based index
    kind                DW ?        ; 04h: CONCEPT_KIND_*
    flags               DW ?        ; 06h
    lex_offset          DD ?        ; 08h: offset into SEC_ID_LEXICON_STR
    lex_len             DW ?        ; 0Ch: UTF-8 byte length (excl. NUL)
    freq_sat            DW ?        ; 0Eh: saturating count
    hash64              DQ ?        ; 10h: FNV-1a 64-bit hash
    first_prov_id       DD ?        ; 18h
    reserved0           DD ?        ; 1Ch: must be 0
CONCEPT_REC ENDS

; CSR_EDGE — Exactly 24 bytes (18h)
CSR_EDGE STRUCT 8
    dst_concept_id      DD ?        ; 00h
    rel_type            DW ?        ; 04h: REL_*
    flags               DW ?        ; 06h
    weight_q16          DD ?        ; 08h: Q16.16 fixed-point weight
    prov_id             DD ?        ; 0Ch
    seq_order           DQ ?        ; 10h: monotonic insertion sequence
CSR_EDGE ENDS

; PROVENANCE_REC — Exactly 64 bytes (40h) — deterministic, full 256-bit SHA-256
PROVENANCE_REC STRUCT 8
    prov_id             DD ?        ; 00h
    source_kind         DW ?        ; 04h: SRC_KIND_*
    attest_flags        DW ?        ; 06h
    path_lex_offset     DD ?        ; 08h
    path_lex_len        DD ?        ; 0Ch
    span_offset         DQ ?        ; 10h
    span_length         DD ?        ; 18h
    line_number         DD ?        ; 1Ch
    sha256              BYTE 32 DUP(?) ; 20h: full 32-byte SHA-256
PROVENANCE_REC ENDS

; TRIPLE_REC — Exactly 16 bytes (10h)
TRIPLE_REC STRUCT 8
    subj_id             DD ?        ; 00h
    rel_type            DW ?        ; 04h
    flags               DW ?        ; 06h
    obj_id              DD ?        ; 08h
    prov_id             DD ?        ; 0Ch
TRIPLE_REC ENDS

; Typed visual knowledge record. No process pointers are persisted.
CREATIVE_PROPERTY_REC STRUCT 8
    EntityId        DD ?
    PropertyId      DD ?
    ValueType       DD ?
    Flags           DD ?
    Value0          DQ ?
    Value1          DQ ?
    Value2          DQ ?
    Value3          DQ ?
    ProvenanceId    DD ?
    Generation      DD ?
    Confidence      DD ?
    Reserved        DD ?
CREATIVE_PROPERTY_REC ENDS
.ERRNZ (SIZEOF CREATIVE_PROPERTY_REC) - 64

CREATIVE_VALUE_RGBA32 EQU 1
CREATIVE_VALUE_FIXED  EQU 2
CREATIVE_VALUE_CONCEPT EQU 3
CREATIVE_PROP_COLOR EQU 1
CREATIVE_PROP_SHAPE EQU 2
CREATIVE_PROP_RADIUS EQU 3
CREATIVE_PROP_SCALE EQU 4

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

; B20 side-table records. These do not alter CSR_EDGE or PROVENANCE_REC.
GENESIS_HYPOTHESIS STRUCT 8
    hypothesis_id       DD ?
    subject_id          DD ?
    predicate_id        DD ?
    object_id           DD ?
    epistemic_state     DD ?
    evidence_flags      DD ?
    confidence_q16      DD ?
    proposer_type       DD ?
    proposer_id         DD ?
    check_id            DD ?
    provenance_id       DD ?
    contradiction_id    DD ?
    generation          DQ ?
    estimated_cost      DD ?
    reasoning_flags     DD ?
GENESIS_HYPOTHESIS ENDS

GENESIS_CHECK_REC STRUCT 8
    check_id            DD ?
    hypothesis_id       DD ?
    check_type          DD ?
    result              DD ?
    expected_value      DQ ?
    observed_value      DQ ?
    provenance_id       DD ?
    error_code          DD ?
    source_revision_id  DQ ?
    elapsed_ticks       DQ ?
    evidence_flags      DD ?
    reserved            DD ?
GENESIS_CHECK_REC ENDS

GENESIS_EVIDENCE_REC STRUCT 8
    artifact_sha256     BYTE 32 DUP(?)
    provenance_id       DD ?
    source_id            DD ?
    source_offset       DQ ?
    source_length       DQ ?
    evidence_type       DD ?
    evidence_flags      DD ?
GENESIS_EVIDENCE_REC ENDS

.ERRNZ (SIZEOF GENESIS_HYPOTHESIS) - 64
.ERRNZ (SIZEOF GENESIS_CHECK_REC) - 64
.ERRNZ (SIZEOF GENESIS_EVIDENCE_REC) - 64

GENESIS_CHECK_DESC STRUCT 8
    check_id            DD ?
    cost                DD ?
    flags               DD ?
    reserved            DD ?
    handler             DQ ?
GENESIS_CHECK_DESC ENDS

GENESIS_CHECK_INPUT STRUCT 8
    expected_value      DQ ?
    observed_value      DQ ?
    aux_a               DQ ?
    aux_b               DQ ?
    data_ptr            DQ ?
    source_revision_id  DQ ?
GENESIS_CHECK_INPUT ENDS

.ERRNZ (SIZEOF GENESIS_CHECK_DESC) - 24
.ERRNZ (SIZEOF GENESIS_CHECK_INPUT) - 48

PROP_MAX_BYTES                  EQU 4096
PROP_MAX_KEY                    EQU 32
PROP_MAX_VAL                    EQU 512
PROP_OK                         EQU 0
PROP_ERR_BOUNDS                 EQU 1
PROP_ERR_SYNTAX                 EQU 2
PROP_ERR_UNKNOWN_KEY            EQU 4
PROP_ERR_DUP_KEY                EQU 5
PROP_ERR_BAD_VALUE              EQU 6
PROP_ERR_OVERFLOW               EQU 7
PROP_ERR_MISSING_REQ             EQU 9
PROP_ERR_NO_END                  EQU 10
PROP_ERR_TRAILING                EQU 11
PROP_VALTYPE_UINT64              EQU 1

GENESIS_PROPOSAL STRUCT 8
    proposer_type       DD ?
    value_type          DD ?
    check_id            DD ?
    confidence_q16      DD ?
    subject_id          DD ?
    predicate_id        DD ?
    object_id           DD ?
    reserved            DD ?
    expected_value      DQ ?
    object_u64          DQ ?
    record_count        DQ ?
    source_id           DQ ?
GENESIS_PROPOSAL ENDS

.ERRNZ (SIZEOF GENESIS_PROPOSAL) - 64

GENESIS_STRATEGY_REC STRUCT 8
    strategy_id         DD ?
    state                DD ?
    success_count       DD ?
    failure_count       DD ?
    confidence_q16      DD ?
    last_result         DD ?
    provenance_id       DD ?
    reserved            DD ?
    generation          DQ ?
    cost_q16            DD ?
    flags               DD ?
    reserved2           DQ ?
    reserved3           DD ?
GENESIS_STRATEGY_REC ENDS

.ERRNZ (SIZEOF GENESIS_STRATEGY_REC) - 64

; B30 caller-owned bounded reasoning side-table store.
GENESIS_REASONING_STORE STRUCT 8
    pHypotheses        DQ ?
    pChecks            DQ ?
    pEvidence          DQ ?
    pStrategies        DQ ?
    cap_hypotheses     DD ?
    cap_checks         DD ?
    cap_evidence       DD ?
    cap_strategies     DD ?
    count_hypotheses   DD ?
    count_checks       DD ?
    count_evidence     DD ?
    count_strategies   DD ?
    reserved           DQ 8 DUP(?)
GENESIS_REASONING_STORE ENDS
.ERRNZ (SIZEOF GENESIS_REASONING_STORE) - 128
STORE_OK                    EQU 0
STORE_ERR_ARGS              EQU 1
STORE_ERR_FULL              EQU 2
STORE_ERR_RANGE             EQU 3
STORE_ERR_FORMAT            EQU 4

GENESIS_REASONING_SNAPSHOT STRUCT 8
    magic              DD ?
    version            DD ?
    header_bytes       DD ?
    reserved           DD ?
    count_hypotheses   DD ?
    count_checks       DD ?
    count_evidence     DD ?
    count_strategies   DD ?
GENESIS_REASONING_SNAPSHOT ENDS
.ERRNZ (SIZEOF GENESIS_REASONING_SNAPSHOT) - 32

; ------------------------------------------------------------------------------
; 6. Runtime Context & Mutable Indexing Structures
; ------------------------------------------------------------------------------

; SENTENCE_SLOT — Exactly 16 bytes (10h)
SENTENCE_SLOT STRUCT 8
    concept_id          DD ?        ; 00h
    role_tag            DW ?        ; 04h
    token_len           DW ?        ; 06h
    hash64              DQ ?        ; 08h
SENTENCE_SLOT ENDS

; SENTENCE_CTX — Exactly 1040 bytes (410h)
SENTENCE_CTX STRUCT 8
    count               DD ?        ; 00h
    prov_id             DD ?        ; 04h
    line_number         DQ ?        ; 08h
    slots               SENTENCE_SLOT SENTENCE_WINDOW_CAP DUP(<>) ; 10h..40Fh
SENTENCE_CTX ENDS

; GENESIS_CTX — Runtime arena & state descriptor (308 bytes / 134h)
GENESIS_CTX STRUCT 8
    pConcepts           DQ ?        ; 00h: CONCEPT_REC[cap_concepts]
    pRowPtr             DQ ?        ; 08h: DWORD[cap_concepts + 1] (PRESERVED - genesis_scene.obj expects here)
    pEdges              DQ ?        ; 10h: CSR_EDGE[cap_edges]
    pProvenance         DQ ?        ; 18h: PROVENANCE_REC[cap_prov]
    pLexicon            DQ ?        ; 20h: BYTE[cap_lexicon]
    pTriples            DQ ?        ; 28h: TRIPLE_REC[cap_triples]
    pConceptHashTab     DQ ?        ; 30h: DWORD[hash_cap] -> concept_id or 0FFFFFFFFh
    pEdgeBuildHead      DQ ?        ; 38h: DWORD[cap_concepts]
    pEdgeBuildNext      DQ ?        ; 40h: DWORD[cap_triples]
    cap_concepts        DD ?        ; 48h
    cap_edges           DD ?        ; 4Ch
    cap_prov            DD ?        ; 50h
    cap_lexicon         DD ?        ; 54h
    cap_triples         DD ?        ; 58h
    hash_cap            DD ?        ; 5Ch
    concept_count       DD ?        ; 60h
    edge_count          DD ?        ; 64h
    prov_count          DD ?        ; 68h
    triple_count        DD ?        ; 6Ch
    lexicon_used        DD ?        ; 70h
    csr_dirty           DD ?        ; 74h
    mode_flags          DD ?        ; 78h
    last_error          DD ?        ; 7Ch
    pLearnPathW         DQ ?        ; 80h
    pLearnSourcePathW   DQ ?        ; 88h
    pSavePathW          DQ ?        ; 90h
    pLoadPathW          DQ ?        ; 98h
    pAskQueryW          DQ ?        ; A0h
    hStdOut             DQ ?        ; A8h
    hStdErr             DQ ?        ; B0h
    authoritative_generation DQ ?   ; B8h: persisted logical source generation
    pScene                DQ ?        ; C0h: creative section arena
    scene_count           DD ?        ; C8h: number of scene objects
    scene_cap             DD ?        ; CCh: section capacity
    pPromptA              DQ ?        ; D0h: normalized prompt string
    prompt_len            DD ?        ; D8h: prompt length
    pad_creative_0        DD ?        ; DCh: alignment pad
    pHtmlBuf              DQ ?        ; E0h: HTML output buffer
    html_len              DD ?        ; E8h: HTML output length
    html_cap              DD ?        ; ECh: HTML output capacity
    pRels                 DQ ?        ; F0h: relationship arena
    rel_count             DD ?        ; F8h: relationship count
    rel_cap               DD ?        ; FCh: relationship capacity
    pParts                DQ ?        ; 100h: geometry parts arena
    parts_count           DD ?        ; 108h: parts count
    parts_cap             DD ?        ; 10Ch: parts capacity
    pPathStr              DQ ?        ; 110h: path string buffer
    path_off              DD ?        ; 118h: path write offset
    path_cap              DD ?        ; 11Ch: path buffer capacity
    canvas_w              DD ?        ; 120h: canvas width
    canvas_h              DD ?        ; 12Ch: canvas height
    draw_flags            DD ?        ; 130h: draw flags
    generation            DQ ?        ; 134h: creative generation counter
GENESIS_CTX ENDS

.ERRNZ (RAMF_FIRST_PAYLOAD_OFFSET AND 3Fh)

; ------------------------------------------------------------------------------
; 8. Cross-Module ABI Prototypes (Windows x64 Calling Convention)
; ------------------------------------------------------------------------------
EXTERNDEF Genesis_Create:PROC               ; RCX = pCtx -> EAX = GEN_OK / err
EXTERNDEF Genesis_Destroy:PROC              ; RCX = pCtx -> void
EXTERNDEF Genesis_LearnText:PROC            ; RCX = pCtx, RDX = pPathW -> EAX = status
EXTERNDEF WStrLenW:PROC
EXTERNDEF Genesis_LearnBuffer:PROC          ; RCX = pCtx, RDX = UTF-8 bytes, R8D = length, R9D = provenance
EXTERNDEF Genesis_LearnSource:PROC          ; RCX = pCtx, RDX = pPathW -> EAX = status
EXTERNDEF Genesis_CompactCsr:PROC           ; RCX = pCtx -> EAX = status
EXTERNDEF Genesis_Save:PROC                 ; RCX = pCtx, RDX = pPathW -> EAX = status
EXTERNDEF Genesis_Load:PROC                 ; RCX = pCtx, RDX = pPathW -> EAX = status
EXTERNDEF Genesis_Query:PROC                ; RCX = pCtx, RDX = pQueryW -> EAX = status
EXTERNDEF Genesis_Verify:PROC               ; RCX = pCtx -> EAX = status
EXTERNDEF Genesis_Inspect:PROC              ; RCX = pCtx -> EAX = status
EXTERNDEF Genesis_Certify:PROC              ; RCX = pCtx -> EAX = status
EXTERNDEF Genesis_CreativePropertyAcquire:PROC
EXTERNDEF Genesis_CreativePropertyLookup:PROC
EXTERNDEF Genesis_CreativePropertyResolveColor:PROC
EXTERNDEF Genesis_CreativeSectionValidateHeader:PROC
EXTERNDEF Genesis_CreativeSectionMeasure:PROC
EXTERNDEF Genesis_CreativeSectionMeasureCount:PROC
EXTERNDEF Genesis_RamfV4DirectoryGeometry:PROC
EXTERNDEF Genesis_RamfV4BuildDirectory:PROC
EXTERNDEF Genesis_RamfV4SerializeCreativeSection:PROC
EXTERNDEF GenesisCrc64_Compute:PROC
EXTERNDEF Genesis_CreativeSectionComputeCrc:PROC
EXTERNDEF Genesis_RamfV4ValidateDirectory:PROC
EXTERNDEF Genesis_CreativeSectionSerialize:PROC
EXTERNDEF Genesis_CreativeSectionDeserialize:PROC
EXTERNDEF Genesis_RamfVersionContract:PROC
EXTERNDEF Genesis_RamfExpectedSections:PROC
EXTERNDEF Genesis_RamfV4Save:PROC
EXTERNDEF Genesis_RamfV4Load:PROC
EXTERNDEF Genesis_CreativeGenerate:PROC     ; RCX = pCtx, RDX = prompt, R8 = output -> EAX = status
EXTERNDEF Genesis_AdvanceGeneration:PROC    ; RCX = pCtx -> EAX = 1 / 0
ENDIF ; GENESIS_G19_INC
