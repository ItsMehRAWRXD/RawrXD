; B29-R byte-exact harness for the bounded Flash response pipeline.
INCLUDE genesis_g19.inc
EXTERN GenesisFlashRespond:PROC
EXTERN ExitProcess:PROC

.DATA
ALIGN 8
g_ctx GENESIS_CTX <>
g_concepts CONCEPT_REC 2 DUP(<>)
g_hyp GENESIS_HYPOTHESIS <>
g_lex DB 'alpha',0,'beta',0
g_out DB 128 DUP(0)

.CODE
PUBLIC flashRuntimeHarnessCRTStartup
flashRuntimeHarnessCRTStartup PROC FRAME
    sub rsp,28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    lea rax,g_concepts
    mov [g_ctx].GENESIS_CTX.pConcepts,rax
    lea rax,g_lex
    mov [g_ctx].GENESIS_CTX.pLexicon,rax
    mov DWORD PTR [g_ctx].GENESIS_CTX.concept_count,2
    mov DWORD PTR [g_concepts+0].CONCEPT_REC.concept_id,0
    mov DWORD PTR [g_concepts+0].CONCEPT_REC.lex_offset,0
    mov WORD PTR [g_concepts+0].CONCEPT_REC.lex_len,5
    mov DWORD PTR [g_concepts+SIZEOF CONCEPT_REC].CONCEPT_REC.concept_id,1
    mov DWORD PTR [g_concepts+SIZEOF CONCEPT_REC].CONCEPT_REC.lex_offset,6
    mov WORD PTR [g_concepts+SIZEOF CONCEPT_REC].CONCEPT_REC.lex_len,4
    mov DWORD PTR [g_hyp].GENESIS_HYPOTHESIS.subject_id,0
    mov DWORD PTR [g_hyp].GENESIS_HYPOTHESIS.predicate_id,REL_CAUSES
    mov DWORD PTR [g_hyp].GENESIS_HYPOTHESIS.object_id,1
    mov DWORD PTR [g_hyp].GENESIS_HYPOTHESIS.epistemic_state,EPI_VERIFIED
    lea rcx,g_ctx
    lea rdx,g_hyp
    lea r8,g_out
    mov r9d,128
    mov r15d,6
    call GenesisFlashRespond
    test eax,eax
    jz pipeline_ok
    mov ecx,eax
    call ExitProcess
pipeline_ok:
    ; Compare the complete 28-byte response, including the NUL.
    lea rsi,g_expected
    lea rdi,g_out
    mov ecx,28
    repe cmpsb
    jne harness_fail
    xor ecx,ecx
    call ExitProcess
harness_fail:
    mov ecx,7
    call ExitProcess
flashRuntimeHarnessCRTStartup ENDP

.DATA
g_expected DB 'Verified: alpha causes beta',0
END
