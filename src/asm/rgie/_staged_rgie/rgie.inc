IFNDEF RGIE_INC_GUARD
RGIE_INC_GUARD EQU 1
; ============================================================================
; rgie.inc ??? Shared declarations for RGIE (RawrXD Generative Intelligence Engine)
; Pure MASM x64 ??? zero external ML frameworks.
; ============================================================================

OPTION CASEMAP:NONE

;---------------------------------------------------------------------------
; Version
;---------------------------------------------------------------------------
RGIE_VER_MAJOR    EQU 0
RGIE_VER_MINOR    EQU 1
RGIE_VER_PATCH    EQU 0

;---------------------------------------------------------------------------
; Execution modes (Section 5)
;---------------------------------------------------------------------------
RGIE_MODE_A       EQU 0   ; Zero neural parameters ??? pure symbolic
RGIE_MODE_B       EQU 1   ; Hybrid native intelligence
RGIE_MODE_C       EQU 2   ; Universal model augmentation

;---------------------------------------------------------------------------
; Pipeline stage ids
;---------------------------------------------------------------------------
RGIE_STAGE_INIT             EQU 0
RGIE_STAGE_UTF8             EQU 1
RGIE_STAGE_TOKENIZE         EQU 2
RGIE_STAGE_MORPHOLOGY       EQU 3
RGIE_STAGE_SYNTAX           EQU 4
RGIE_STAGE_SEMANTICS        EQU 5
RGIE_STAGE_INTENT           EQU 6
RGIE_STAGE_ENTITIES         EQU 7
RGIE_STAGE_RELATIONS        EQU 8
RGIE_STAGE_RETRIEVAL        EQU 9
RGIE_STAGE_ASSOCIATION      EQU 10
RGIE_STAGE_LOGIC            EQU 11
RGIE_STAGE_INFERENCE        EQU 12
RGIE_STAGE_DEDUCTION        EQU 13
RGIE_STAGE_INDUCTION        EQU 14
RGIE_STAGE_ABDUCTION        EQU 15
RGIE_STAGE_MATH             EQU 16
RGIE_STAGE_CONSTRAINTS      EQU 17
RGIE_STAGE_PLANNER          EQU 18
RGIE_STAGE_SEARCH           EQU 19
RGIE_STAGE_PROBABILITY      EQU 20
RGIE_STAGE_CANDIDATES       EQU 21
RGIE_STAGE_RANK             EQU 22
RGIE_STAGE_CONTRADICTION    EQU 23
RGIE_STAGE_EVIDENCE         EQU 24
RGIE_STAGE_VERIFY           EQU 25
RGIE_STAGE_CORRECT          EQU 26
RGIE_STAGE_GRAMMAR          EQU 27
RGIE_STAGE_GENERATE         EQU 28
RGIE_STAGE_STREAM           EQU 29
RGIE_STAGE_DONE             EQU 30

;---------------------------------------------------------------------------
; Status codes
;---------------------------------------------------------------------------
RGIE_OK                     EQU 0
RGIE_ERR_INVALID_ARG        EQU 1
RGIE_ERR_OUT_OF_MEMORY      EQU 2
RGIE_ERR_INVALID_UTF8       EQU 3
RGIE_ERR_NOT_INITIALIZED    EQU 4
RGIE_ERR_UNSUPPORTED_MODE   EQU 5
RGIE_ERR_PIPELINE_FAILURE   EQU 6

;---------------------------------------------------------------------------
; Fixed point Q16.16 (value = raw / 65536)
;---------------------------------------------------------------------------
RGIE_FIXED_ONE      EQU 00010000h
RGIE_FIXED_HALF     EQU 00008000h
RGIE_FIXED_QUARTER  EQU 00004000h

;---------------------------------------------------------------------------
; Windows x64 shadow space (32 bytes, caller-allocated before CALL)
;---------------------------------------------------------------------------
RGIE_SHADOW         EQU 32

;---------------------------------------------------------------------------
; Token type codes
;---------------------------------------------------------------------------
TOK_TYPE_WORD     EQU 0
TOK_TYPE_PUNCT    EQU 1
TOK_TYPE_SPACE    EQU 2
TOK_TYPE_NUMBER   EQU 3
TOK_TYPE_OTHER    EQU 4

;---------------------------------------------------------------------------
; Evidence source codes
;---------------------------------------------------------------------------
EVD_SRC_NONE      EQU 0
EVD_SRC_RETRIEVAL EQU 1
EVD_SRC_LOGIC     EQU 2
EVD_SRC_MATH      EQU 3
EVD_SRC_GRAPH     EQU 4
EVD_SRC_LANGUAGE  EQU 5

;---------------------------------------------------------------------------
; Record sizes (bytes)
;---------------------------------------------------------------------------
CTX_RECORD_SIZE   EQU 256
TOK_RECORD_SIZE   EQU 32
CAN_RECORD_SIZE   EQU 64
EVD_RECORD_SIZE   EQU 32
NODE_RECORD_SIZE  EQU 32
EDGE_RECORD_SIZE  EQU 32

;---------------------------------------------------------------------------
; Context block field offsets (all qword)
;---------------------------------------------------------------------------
CTX_magic                 EQU 0
CTX_mode                  EQU 8
CTX_stage                 EQU 16
CTX_status                EQU 24
CTX_request_id            EQU 32
CTX_input_ptr             EQU 40
CTX_input_len             EQU 48
CTX_token_count           EQU 56
CTX_tokens_ptr            EQU 64
CTX_candidate_count       EQU 72
CTX_candidates_ptr        EQU 80
CTX_best_candidate_index  EQU 88
CTX_confidence            EQU 96
CTX_evidence_sum          EQU 104
CTX_contradiction_count   EQU 112
CTX_work_mem              EQU 120
CTX_work_mem_size         EQU 128
CTX_work_mem_used         EQU 136
CTX_response_ptr          EQU 144
CTX_response_len          EQU 152
CTX_response_cap          EQU 160
CTX_aux_ptr               EQU 168   ; general auxiliary array pointer
CTX_aux_used              EQU 176   ; bytes used of auxiliary array
; bytes 184..255 reserved

;---------------------------------------------------------------------------
; Token record offsets
;---------------------------------------------------------------------------
TOK_offset        EQU 0
TOK_length        EQU 8
TOK_cp_count      EQU 16
TOK_type          EQU 24

;---------------------------------------------------------------------------
; Candidate record offsets
;---------------------------------------------------------------------------
CAN_text_ptr        EQU 0
CAN_text_len        EQU 8
CAN_score           EQU 16
CAN_confidence      EQU 24
CAN_evidence        EQU 32
CAN_contradictions  EQU 40
CAN_verified        EQU 48
CAN_rank            EQU 56

;---------------------------------------------------------------------------
; Evidence record offsets
;---------------------------------------------------------------------------
EVD_candidate_index EQU 0
EVD_source          EQU 8
EVD_strength        EQU 16
EVD_confirmed       EQU 24

;---------------------------------------------------------------------------
; Node / edge record offsets
;---------------------------------------------------------------------------
NODE_id            EQU 0
NODE_name_ptr      EQU 8
NODE_name_len      EQU 16
NODE_type          EQU 24

EDGE_from          EQU 0
EDGE_to            EQU 8
EDGE_type_ptr      EQU 16
EDGE_type_len      EQU 24

;---------------------------------------------------------------------------
; Kernel32 imports (Windows x64 API)
;---------------------------------------------------------------------------
IFNDEF __IMPL_GetProcessHeap
IFNDEF __IMPL_GetProcessHeap
IFNDEF __IMPL_GetProcessHeap
EXTERN GetProcessHeap:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_HeapAlloc
IFNDEF __IMPL_HeapAlloc
IFNDEF __IMPL_HeapAlloc
EXTERN HeapAlloc:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_HeapFree
IFNDEF __IMPL_HeapFree
IFNDEF __IMPL_HeapFree
EXTERN HeapFree:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_GetStdHandle
IFNDEF __IMPL_GetStdHandle
IFNDEF __IMPL_GetStdHandle
EXTERN GetStdHandle:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_WriteFile
IFNDEF __IMPL_WriteFile
IFNDEF __IMPL_WriteFile
EXTERN WriteFile:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_ExitProcess
IFNDEF __IMPL_ExitProcess
IFNDEF __IMPL_ExitProcess
EXTERN ExitProcess:PROC
ENDIF
ENDIF
ENDIF

;---------------------------------------------------------------------------
; Cross-module RGIE procedures
;---------------------------------------------------------------------------
IFNDEF __IMPL_RgieCore_RunPipeline
IFNDEF __IMPL_RgieCore_RunPipeline
IFNDEF __IMPL_RgieCore_RunPipeline
EXTERN RgieCore_RunPipeline:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieCore_DispatchStage
IFNDEF __IMPL_RgieCore_DispatchStage
IFNDEF __IMPL_RgieCore_DispatchStage
EXTERN RgieCore_DispatchStage:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieUtf8_Validate
IFNDEF __IMPL_RgieUtf8_Validate
IFNDEF __IMPL_RgieUtf8_Validate
EXTERN RgieUtf8_Validate:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieUtf8_DecodeCodepoints
IFNDEF __IMPL_RgieUtf8_DecodeCodepoints
IFNDEF __IMPL_RgieUtf8_DecodeCodepoints
EXTERN RgieUtf8_DecodeCodepoints:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieUtf8_LeadByteLen
IFNDEF __IMPL_RgieUtf8_LeadByteLen
IFNDEF __IMPL_RgieUtf8_LeadByteLen
EXTERN RgieUtf8_LeadByteLen:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieUtf8_IsContinuation
IFNDEF __IMPL_RgieUtf8_IsContinuation
IFNDEF __IMPL_RgieUtf8_IsContinuation
EXTERN RgieUtf8_IsContinuation:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieTokenize_Run
IFNDEF __IMPL_RgieTokenize_Run
IFNDEF __IMPL_RgieTokenize_Run
EXTERN RgieTokenize_Run:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieMorphology_Analyze
IFNDEF __IMPL_RgieMorphology_Analyze
IFNDEF __IMPL_RgieMorphology_Analyze
EXTERN RgieMorphology_Analyze:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieSyntax_Analyze
IFNDEF __IMPL_RgieSyntax_Analyze
IFNDEF __IMPL_RgieSyntax_Analyze
EXTERN RgieSyntax_Analyze:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieSemantics_BuildFrame
IFNDEF __IMPL_RgieSemantics_BuildFrame
IFNDEF __IMPL_RgieSemantics_BuildFrame
EXTERN RgieSemantics_BuildFrame:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieIntent_Classify
IFNDEF __IMPL_RgieIntent_Classify
IFNDEF __IMPL_RgieIntent_Classify
EXTERN RgieIntent_Classify:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieEntities_Extract
IFNDEF __IMPL_RgieEntities_Extract
IFNDEF __IMPL_RgieEntities_Extract
EXTERN RgieEntities_Extract:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieRelations_Build
IFNDEF __IMPL_RgieRelations_Build
IFNDEF __IMPL_RgieRelations_Build
EXTERN RgieRelations_Build:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieContext_Create
IFNDEF __IMPL_RgieContext_Create
IFNDEF __IMPL_RgieContext_Create
EXTERN RgieContext_Create:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieContext_Destroy
IFNDEF __IMPL_RgieContext_Destroy
IFNDEF __IMPL_RgieContext_Destroy
EXTERN RgieContext_Destroy:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieContext_Alloc
IFNDEF __IMPL_RgieContext_Alloc
IFNDEF __IMPL_RgieContext_Alloc
EXTERN RgieContext_Alloc:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieContext_Reset
IFNDEF __IMPL_RgieContext_Reset
IFNDEF __IMPL_RgieContext_Reset
EXTERN RgieContext_Reset:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGraph_Create
IFNDEF __IMPL_RgieGraph_Create
IFNDEF __IMPL_RgieGraph_Create
EXTERN RgieGraph_Create:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGraph_Destroy
IFNDEF __IMPL_RgieGraph_Destroy
IFNDEF __IMPL_RgieGraph_Destroy
EXTERN RgieGraph_Destroy:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGraph_AddNode
IFNDEF __IMPL_RgieGraph_AddNode
IFNDEF __IMPL_RgieGraph_AddNode
EXTERN RgieGraph_AddNode:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGraph_AddEdge
IFNDEF __IMPL_RgieGraph_AddEdge
IFNDEF __IMPL_RgieGraph_AddEdge
EXTERN RgieGraph_AddEdge:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGraph_FindNode
IFNDEF __IMPL_RgieGraph_FindNode
IFNDEF __IMPL_RgieGraph_FindNode
EXTERN RgieGraph_FindNode:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGraph_Neighbors
IFNDEF __IMPL_RgieGraph_Neighbors
IFNDEF __IMPL_RgieGraph_Neighbors
EXTERN RgieGraph_Neighbors:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieRetrieval_BuildIndex
IFNDEF __IMPL_RgieRetrieval_BuildIndex
IFNDEF __IMPL_RgieRetrieval_BuildIndex
EXTERN RgieRetrieval_BuildIndex:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieRetrieval_Query
IFNDEF __IMPL_RgieRetrieval_Query
IFNDEF __IMPL_RgieRetrieval_Query
EXTERN RgieRetrieval_Query:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieAssociation_Activate
IFNDEF __IMPL_RgieAssociation_Activate
IFNDEF __IMPL_RgieAssociation_Activate
EXTERN RgieAssociation_Activate:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieVector_Dot
IFNDEF __IMPL_RgieVector_Dot
IFNDEF __IMPL_RgieVector_Dot
EXTERN RgieVector_Dot:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieVector_CosineSimilarity
IFNDEF __IMPL_RgieVector_CosineSimilarity
IFNDEF __IMPL_RgieVector_CosineSimilarity
EXTERN RgieVector_CosineSimilarity:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieVector_Normalize
IFNDEF __IMPL_RgieVector_Normalize
IFNDEF __IMPL_RgieVector_Normalize
EXTERN RgieVector_Normalize:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieLogic_EvalExpression
IFNDEF __IMPL_RgieLogic_EvalExpression
IFNDEF __IMPL_RgieLogic_EvalExpression
EXTERN RgieLogic_EvalExpression:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieLogic_ModusPonens
IFNDEF __IMPL_RgieLogic_ModusPonens
IFNDEF __IMPL_RgieLogic_ModusPonens
EXTERN RgieLogic_ModusPonens:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieInference_ForwardChain
IFNDEF __IMPL_RgieInference_ForwardChain
IFNDEF __IMPL_RgieInference_ForwardChain
EXTERN RgieInference_ForwardChain:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieDeduction_Prove
IFNDEF __IMPL_RgieDeduction_Prove
IFNDEF __IMPL_RgieDeduction_Prove
EXTERN RgieDeduction_Prove:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieInduction_Generalize
IFNDEF __IMPL_RgieInduction_Generalize
IFNDEF __IMPL_RgieInduction_Generalize
EXTERN RgieInduction_Generalize:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieAbduction_Hypothesize
IFNDEF __IMPL_RgieAbduction_Hypothesize
IFNDEF __IMPL_RgieAbduction_Hypothesize
EXTERN RgieAbduction_Hypothesize:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieMath_Add64
IFNDEF __IMPL_RgieMath_Add64
IFNDEF __IMPL_RgieMath_Add64
EXTERN RgieMath_Add64:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieMath_Sub64
IFNDEF __IMPL_RgieMath_Sub64
IFNDEF __IMPL_RgieMath_Sub64
EXTERN RgieMath_Sub64:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieMath_Mul64
IFNDEF __IMPL_RgieMath_Mul64
IFNDEF __IMPL_RgieMath_Mul64
EXTERN RgieMath_Mul64:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieMath_Div64
IFNDEF __IMPL_RgieMath_Div64
IFNDEF __IMPL_RgieMath_Div64
EXTERN RgieMath_Div64:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieMath_Eval
IFNDEF __IMPL_RgieMath_Eval
IFNDEF __IMPL_RgieMath_Eval
EXTERN RgieMath_Eval:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieMath_Gcd
IFNDEF __IMPL_RgieMath_Gcd
IFNDEF __IMPL_RgieMath_Gcd
EXTERN RgieMath_Gcd:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieMath_IsPrime
IFNDEF __IMPL_RgieMath_IsPrime
IFNDEF __IMPL_RgieMath_IsPrime
EXTERN RgieMath_IsPrime:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieConstraints_Solve
IFNDEF __IMPL_RgieConstraints_Solve
IFNDEF __IMPL_RgieConstraints_Solve
EXTERN RgieConstraints_Solve:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgiePlan_Decompose
IFNDEF __IMPL_RgiePlan_Decompose
IFNDEF __IMPL_RgiePlan_Decompose
EXTERN RgiePlan_Decompose:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieSearch_BestFirst
IFNDEF __IMPL_RgieSearch_BestFirst
IFNDEF __IMPL_RgieSearch_BestFirst
EXTERN RgieSearch_BestFirst:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieProbability_Softmax
IFNDEF __IMPL_RgieProbability_Softmax
IFNDEF __IMPL_RgieProbability_Softmax
EXTERN RgieProbability_Softmax:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieProbability_LogAdd
IFNDEF __IMPL_RgieProbability_LogAdd
IFNDEF __IMPL_RgieProbability_LogAdd
EXTERN RgieProbability_LogAdd:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieCandidates_Generate
IFNDEF __IMPL_RgieCandidates_Generate
IFNDEF __IMPL_RgieCandidates_Generate
EXTERN RgieCandidates_Generate:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieRank_ScoreCandidates
IFNDEF __IMPL_RgieRank_ScoreCandidates
IFNDEF __IMPL_RgieRank_ScoreCandidates
EXTERN RgieRank_ScoreCandidates:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieContradiction_Detect
IFNDEF __IMPL_RgieContradiction_Detect
IFNDEF __IMPL_RgieContradiction_Detect
EXTERN RgieContradiction_Detect:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieEvidence_Accumulate
IFNDEF __IMPL_RgieEvidence_Accumulate
IFNDEF __IMPL_RgieEvidence_Accumulate
EXTERN RgieEvidence_Accumulate:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieEvidence_Reconcile
IFNDEF __IMPL_RgieEvidence_Reconcile
IFNDEF __IMPL_RgieEvidence_Reconcile
EXTERN RgieEvidence_Reconcile:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieVerify_Candidate
IFNDEF __IMPL_RgieVerify_Candidate
IFNDEF __IMPL_RgieVerify_Candidate
EXTERN RgieVerify_Candidate:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieVerify_Run
IFNDEF __IMPL_RgieVerify_Run
IFNDEF __IMPL_RgieVerify_Run
EXTERN RgieVerify_Run:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieCorrect_Apply
IFNDEF __IMPL_RgieCorrect_Apply
IFNDEF __IMPL_RgieCorrect_Apply
EXTERN RgieCorrect_Apply:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGrammar_Article
IFNDEF __IMPL_RgieGrammar_Article
IFNDEF __IMPL_RgieGrammar_Article
EXTERN RgieGrammar_Article:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGrammar_Pluralize
IFNDEF __IMPL_RgieGrammar_Pluralize
IFNDEF __IMPL_RgieGrammar_Pluralize
EXTERN RgieGrammar_Pluralize:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGrammar_Conjugate
IFNDEF __IMPL_RgieGrammar_Conjugate
IFNDEF __IMPL_RgieGrammar_Conjugate
EXTERN RgieGrammar_Conjugate:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGrammar_CapitalizeSentence
IFNDEF __IMPL_RgieGrammar_CapitalizeSentence
IFNDEF __IMPL_RgieGrammar_CapitalizeSentence
EXTERN RgieGrammar_CapitalizeSentence:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieGenerate_BuildResponse
IFNDEF __IMPL_RgieGenerate_BuildResponse
IFNDEF __IMPL_RgieGenerate_BuildResponse
EXTERN RgieGenerate_BuildResponse:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieStream_Emit
IFNDEF __IMPL_RgieStream_Emit
IFNDEF __IMPL_RgieStream_Emit
EXTERN RgieStream_Emit:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieStream_Flush
IFNDEF __IMPL_RgieStream_Flush
IFNDEF __IMPL_RgieStream_Flush
EXTERN RgieStream_Flush:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieStream_WriteToStdout
IFNDEF __IMPL_RgieStream_WriteToStdout
IFNDEF __IMPL_RgieStream_WriteToStdout
EXTERN RgieStream_WriteToStdout:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_RgieConfidence_Calculate
IFNDEF __IMPL_RgieConfidence_Calculate
IFNDEF __IMPL_RgieConfidence_Calculate
EXTERN RgieConfidence_Calculate:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_Rgie_Initialize
IFNDEF __IMPL_Rgie_Initialize
IFNDEF __IMPL_Rgie_Initialize
EXTERN Rgie_Initialize:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_Rgie_Execute
IFNDEF __IMPL_Rgie_Execute
IFNDEF __IMPL_Rgie_Execute
EXTERN Rgie_Execute:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_Rgie_GetResponse
IFNDEF __IMPL_Rgie_GetResponse
IFNDEF __IMPL_Rgie_GetResponse
EXTERN Rgie_GetResponse:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_Rgie_GetConfidence
IFNDEF __IMPL_Rgie_GetConfidence
IFNDEF __IMPL_Rgie_GetConfidence
EXTERN Rgie_GetConfidence:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_Rgie_Shutdown
IFNDEF __IMPL_Rgie_Shutdown
IFNDEF __IMPL_Rgie_Shutdown
EXTERN Rgie_Shutdown:PROC
ENDIF
ENDIF
ENDIF
IFNDEF __IMPL_Rgie_Version
IFNDEF __IMPL_Rgie_Version
IFNDEF __IMPL_Rgie_Version
EXTERN Rgie_Version:PROC
ENDIF
ENDIF
ENDIF


ENDIF ; RGIE_INC_GUARD
