INCLUDE genesis_g19.inc

.DATA
; Dummy instances for offset verification (compile-time evaluated via .ERRNZ)
_hdr      RAMF_HDR      <>
_desc     RAMF_SEC_DESC <>
_concept  CONCEPT_REC   <>
_edge     CSR_EDGE      <>
_prov     PROVENANCE_REC <>
_triple   TRIPLE_REC    <>
_slot     SENTENCE_SLOT <>
_ctx_sent SENTENCE_CTX  <>
_ctx      GENESIS_CTX   <>

.CODE
VerifyG19AbiStub PROC
    xor eax, eax
    ret
VerifyG19AbiStub ENDP
END